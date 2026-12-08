# deSEC (DNS module)

Sets the ACME `_acme-challenge` TXT record through the [deSEC](https://desec.io) API.

- Field **zone**: the domain as registered at deSEC (e.g. `example.com`).
- Field **token**: an API token (desec.io → Token Management), ideally limited to this domain.

deSEC manages TXT records as one set per name. The module writes the complete set with
`PATCH /api/v1/domains/{zone}/rrsets/`: on cleanup the remaining values, finally an empty set,
which deletes the `_acme-challenge` RRset. Other TXT records under `_acme-challenge` are therefore
replaced while an order runs. deSEC requires a TTL of at least 3600 s; propagation usually takes
under a minute.

Package: `zip autocert-module.zip module.json README.md`, upload under Administration → Modules.
