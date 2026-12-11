# FreeRADIUS for idpdbg's interop tests (see scripts/freeradius.sh).
FROM freeradius/freeradius-server:3.2.11-alpine@sha256:3573f5701d8e47d88016f2e306444f4e0b2860a09720a4f17f4cc068fe85c316
COPY raddb/clients.conf /etc/raddb/clients.conf
COPY raddb/mods-config/files/authorize /etc/raddb/mods-config/files/authorize
COPY raddb/sites-enabled/radsec /etc/raddb/sites-enabled/radsec
COPY raddb/mods-enabled/eap /etc/raddb/mods-enabled/eap
COPY raddb/sites-enabled/coa /etc/raddb/sites-enabled/coa
COPY raddb/policy.d/teap_identity /etc/raddb/policy.d/teap_identity
# Call it first in the default site's authorize section.
RUN sed -i 's/^authorize {$/authorize {\n\tteap_identity/' /etc/raddb/sites-enabled/default && grep -q '^	teap_identity$' /etc/raddb/sites-enabled/default
# In the foreground with every request in the log; threaded, as RadSec needs.
CMD ["radiusd", "-fxx", "-l", "stdout"]
