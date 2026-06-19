# Changelog

Todos los cambios relevantes de MegaShield se documentan aquí. El proyecto sigue
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Changed

- Separada la documentación interna de desarrollo de la documentación pública.
- Alineada la documentación pública con el comportamiento real de v0.1.0.

## [0.1.0] - 2026-06-19

### Added

- VPN local Android basada en `VpnService` para filtrar DNS UDP/53 sobre IPv4.
- Parser DNS defensivo para consultas A y AAAA.
- Motor de reglas exactas y por sufijo, con prioridad de allowlist.
- Blocklist y allowlist locales integradas.
- Resolución DNS mediante Quad9 o Cloudflare.
- Respuestas locales de bloqueo `0.0.0.0` y `::`.
- Registro en memoria de los últimos 200 eventos DNS.
- Pantalla Compose para iniciar o detener la VPN, elegir upstream y ver eventos.
- Tests unitarios, Android Lint y compilación debug en GitHub Actions.
- Documentación de privacidad, permisos, arquitectura, amenazas y limitaciones.

### Fixed

- Sincronización del estado real del servicio VPN con la interfaz.
- Enrutamiento de consultas DNS por el TUN mediante un servidor DNS virtual.
- Parada limpia del servicio y cierre del TUN desde la interfaz.

### Known limitations

- No reenvía tráfico general: TCP, ICMP, IPv6 y UDP distinto de DNS se descartan.
- No intercepta DNS cifrado de las aplicaciones ni inspecciona TCP/53.
- Es una versión de laboratorio para instalación manual, no una release de Play Store.

[Unreleased]: https://github.com/plc50/MegaShield/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/plc50/MegaShield/releases/tag/v0.1.0
