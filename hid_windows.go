//go:build windows

package main

import (
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Windows: FIDO security keys are HID top-level collections with usage
// page 0xF1D0, usage 1, which Windows marks with the hardware ID
// HID_DEVICE_UP:F1D0_U:0001. Since Windows 10 1903 only administrators
// may open them; everyone else goes through the WebAuthn API
// (webauthn_windows.go). So idpdbg finds the keys through SetupAPI, which
// needs no access to the key, and opens one only when it talks to it.

var (
	modHID                  = windows.NewLazySystemDLL("hid.dll")
	procHidDGetHidGUID      = modHID.NewProc("HidD_GetHidGuid")
	procHidDGetProduct      = modHID.NewProc("HidD_GetProductString")
	procHidDGetManufacturer = modHID.NewProc("HidD_GetManufacturerString")
	procHidDGetPreparsed    = modHID.NewProc("HidD_GetPreparsedData")
	procHidDFreePreparsed   = modHID.NewProc("HidD_FreePreparsedData")
	procHidPGetCaps         = modHID.NewProc("HidP_GetCaps")
)

const fidoUsageID = "HID_DEVICE_UP:F1D0_U:0001"

var vidPID = regexp.MustCompile(`(?i)VID_([0-9A-F]{4})&PID_([0-9A-F]{4})`)

// hidAdminNeeded explains a refused open.
const hidAdminNeeded = "Windows lets only administrators talk to FIDO security keys directly: run idpdbg as administrator, or use webauthn register and webauthn login, which go through the Windows WebAuthn API"

func init() {
	hidUnavailable = ""
	hidEnumerate = windowsFIDOKeys
	hidOpen = openWindowsHID
}

func windowsFIDOKeys() ([]hidInfo, error) {
	var guid windows.GUID
	procHidDGetHidGUID.Call(uintptr(unsafe.Pointer(&guid)))
	set, err := windows.SetupDiGetClassDevsEx(nil, "HID", 0, windows.DIGCF_PRESENT|windows.DIGCF_ALLCLASSES, 0, "")
	if err != nil {
		return nil, fmt.Errorf("listing HID devices: %w", err)
	}
	defer set.Close()
	var out []hidInfo
	for i := 0; ; i++ {
		data, err := set.EnumDeviceInfo(i)
		if errors.Is(err, windows.ERROR_NO_MORE_ITEMS) {
			break
		}
		if err != nil {
			continue
		}
		// Windows lists the usage-page ID among the hardware IDs; check the
		// compatible IDs too.
		fido := false
		for _, prop := range []windows.SPDRP{windows.SPDRP_HARDWAREID, windows.SPDRP_COMPATIBLEIDS} {
			v, _ := set.DeviceRegistryProperty(data, prop)
			ids, _ := v.([]string)
			for _, id := range ids {
				fido = fido || strings.EqualFold(id, fidoUsageID)
			}
		}
		if !fido {
			continue
		}
		inst, err := set.DeviceInstanceID(data)
		if err != nil {
			continue
		}
		paths, err := windows.CM_Get_Device_Interface_List(inst, &guid, windows.CM_GET_DEVICE_INTERFACE_LIST_PRESENT)
		if err != nil || len(paths) == 0 || paths[0] == "" {
			continue
		}
		info := hidInfo{Path: paths[0]}
		if m := vidPID.FindStringSubmatch(inst); m != nil {
			v, _ := strconv.ParseUint(m[1], 16, 16)
			p, _ := strconv.ParseUint(m[2], 16, 16)
			info.VendorID, info.ProductID = uint16(v), uint16(p)
		}
		// Product strings need a handle; one without read or write access
		// is enough where Windows allows it.
		if h, err := openHIDHandle(info.Path, 0); err == nil {
			info.Manufacturer, info.Product = hidString(procHidDGetManufacturer, h), hidString(procHidDGetProduct, h)
			windows.CloseHandle(h)
		}
		if info.Product == "" {
			if d, _ := set.DeviceRegistryProperty(data, windows.SPDRP_DEVICEDESC); d != nil {
				info.Product, _ = d.(string)
			}
		}
		out = append(out, info)
	}
	return out, nil
}

func openHIDHandle(path string, access uint32) (windows.Handle, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, err
	}
	return windows.CreateFile(p, access, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OVERLAPPED, 0)
}

func hidString(proc *windows.LazyProc, h windows.Handle) string {
	buf := make([]uint16, 128)
	if r, _, _ := proc.Call(uintptr(h), uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)*2)); r == 0 {
		return ""
	}
	return windows.UTF16ToString(buf)
}

// hidpCaps is HIDP_CAPS from hidpi.h.
type hidpCaps struct {
	Usage, UsagePage                                                   uint16
	InputReportByteLength, OutputReportByteLength, FeatureReportLength uint16
	Reserved                                                           [17]uint16
	Counts                                                             [10]uint16
}

type windowsHID struct {
	h             windows.Handle
	inLen, outLen int
}

func openWindowsHID(path string) (hidDevice, error) {
	h, err := openHIDHandle(path, windows.GENERIC_READ|windows.GENERIC_WRITE)
	if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		return nil, errors.New(hidAdminNeeded)
	}
	if err != nil {
		return nil, err
	}
	var pp uintptr
	if r, _, _ := procHidDGetPreparsed.Call(uintptr(h), uintptr(unsafe.Pointer(&pp))); r == 0 {
		windows.CloseHandle(h)
		return nil, errors.New("HidD_GetPreparsedData failed")
	}
	var caps hidpCaps
	procHidPGetCaps.Call(pp, uintptr(unsafe.Pointer(&caps)))
	procHidDFreePreparsed.Call(pp)
	if caps.UsagePage != 0xF1D0 || caps.Usage != 1 {
		windows.CloseHandle(h)
		return nil, fmt.Errorf("%s is not a FIDO device (usage page 0x%04x)", path, caps.UsagePage)
	}
	// The lengths include the report ID byte.
	return &windowsHID{h: h, inLen: int(caps.InputReportByteLength), outLen: int(caps.OutputReportByteLength)}, nil
}

// io runs one overlapped read or write, waiting up to timeout. A read
// that times out is cancelled and returns 0 bytes.
func (d *windowsHID) io(read bool, buf []byte, timeout time.Duration) (int, error) {
	ev, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return 0, err
	}
	defer windows.CloseHandle(ev)
	ov := windows.Overlapped{HEvent: ev}
	var n uint32
	if read {
		err = windows.ReadFile(d.h, buf, &n, &ov)
	} else {
		err = windows.WriteFile(d.h, buf, &n, &ov)
	}
	if err != nil && !errors.Is(err, windows.ERROR_IO_PENDING) {
		return 0, err
	}
	ms := uint32(timeout / time.Millisecond)
	if w, _ := windows.WaitForSingleObject(ev, ms); w == uint32(windows.WAIT_TIMEOUT) {
		windows.CancelIoEx(d.h, &ov)
		// Wait for the cancellation, so the buffer is no longer in use; a
		// report that arrived meanwhile is still returned.
		if err := windows.GetOverlappedResult(d.h, &ov, &n, true); err != nil {
			if !read {
				return 0, errors.New("the security key did not accept the report in time")
			}
			return 0, nil
		}
		return int(n), nil
	}
	if err := windows.GetOverlappedResult(d.h, &ov, &n, true); err != nil {
		return 0, err
	}
	return int(n), nil
}

func (d *windowsHID) Write(report []byte) error {
	buf := make([]byte, max(d.outLen, 1+hidReportSize)) // report ID 0, then the report
	copy(buf[1:], report)
	_, err := d.io(false, buf, 5*time.Second)
	return err
}

func (d *windowsHID) Read(timeout time.Duration) ([]byte, error) {
	buf := make([]byte, max(d.inLen, 1+hidReportSize))
	n, err := d.io(true, buf, timeout)
	if err != nil || n == 0 {
		return nil, err
	}
	return buf[1:n], nil // without the report ID
}

func (d *windowsHID) Close() error { return windows.CloseHandle(d.h) }
