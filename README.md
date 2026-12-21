> 🇬🇧 **English summary** — FirmadorGDI is the digital-signature service of **GDI (Gestión Documental Inteligente)**, written in **Go**: PDF signing workflows compliant with Argentina's Digital Signature Law 25.506. Part of GDI, an open-source (AGPL-3.0) document-management platform for local governments in Latin America. Live product: [gdilatam.com](https://www.gdilatam.com).

# FirmadorGDI

> Firma PDFs con tu token físico (eToken, ePass2003, YubiKey) desde el navegador.  
> Drop-in replacement de AutoFirma España para municipios de América Latina.

## El problema

AutoFirma España pesa ~80 MB, requiere Java 21 y se rompe constantemente con cada actualización del navegador. Los SaaS internacionales (DocuSign, etc.) no soportan tokens hardware locales como el eToken de la AC ONTI Argentina.

## La solución

Un binario Go de ~10 MB, sin runtime externo, que:

1. Chrome lanza automáticamente cuando el sistema de gestión documental dice "firmar"
2. Muestra un diálogo moderno con el token detectado y un campo PIN
3. Firma con tu clave privada el resumen (SHA-256) del documento — la clave **nunca sale del token**
4. Devuelve la firma al sistema, que la incrusta en el PDF

Desde 1.4.0 **el PDF no viaja**: se queda en el servidor y lo único que cruza la
red son 32 bytes de digest en un sentido y 256 bytes de firma en el otro. Antes,
un expediente de 19 MB se bajaba y se volvía a subir por una conexión municipal
para que al token le llegaran, al final, esos mismos 32 bytes.

```
Chrome  →  gdifirma://sign?...  →  FirmadorGDI.exe
                                        ↓ PKCS#11
                                  Token físico (ePass2003)
                                        ↓ firma de 256 bytes
                                  Backend GDI  →  Notary
                                        ↓
                                  PDF firmado (PAdES)
```

## Estado

🟢 **Sprint 2 completo — MSI distribuido, E2E validado**

| Componente | Estado |
|------------|--------|
| Stack Go + PAdES + sello visible | ✅ Validado |
| Token ePass2003 Feitian (AC ONTI AR) | ✅ Validado |
| URI handler `gdifirma://` en Chrome / Windows | ✅ Validado |
| HTTP storage/retriever (protocolo @firma 1.9) | ✅ Validado |
| Diálogo PIN moderno — tema oscuro WPF | ✅ Validado |
| Retry PIN con feedback visual (máx. 3 intentos) | ✅ Validado |
| Detección de token bloqueado (`CKR_PIN_LOCKED`) | ✅ Validado |
| CUIL + vencimiento del cert en diálogo (sin login) | ✅ Validado |
| E2E completo (Chrome → token físico → PDF firmado) | ✅ Validado |
| Sin flash de consola — `HideWindow` a nivel SO | ✅ Validado |
| Instalador MSI (WiX v7, sin admin) | ✅ Validado |
| Sello visual idéntico a la firma electrónica (Courier, 4 líneas) | ✅ Validado (lo estampa el servidor desde 1.4.0) |
| El PDF no sale del servidor — al token viaja el digest (GDI-405) | ✅ 1.4.0 |
| Code signing (Azure Trusted Signing) | ❌ Descartado por ahora |
| Token con certificado viejo y renovado: se firma con el vigente | 🟡 1.8.0 — sin validar con un token real |
| macOS — instalador `.pkg`, binario universal (Apple Silicon + Intel) | 🟡 1.8.0 — sin validar con un token real |
| Servidor propio cargado al instalar, leído en Windows de 64 bits (el MSI de 32 lo deja en `WOW6432Node`) | ✅ 1.8.1 |
| Sin hosts `*.fly.dev` en la lista de servidores permitidos (Fly dado de baja) | 🟡 1.8.2 — sin publicar |
| Acepta cualquier subdominio de `gdilatam.com` y `gdi.lat`; no sigue redirecciones a otro servidor | 🟡 1.8.2 — sin publicar |
| Firma de Apple (Developer ID + notarización) | ❌ Pendiente: hace falta cuenta de Apple Developer |

## Compatibilidad

| Token | SO | Estado |
|-------|----|--------|
| Feitian ePass2003 (AC ONTI Argentina) | Windows 11 | ✅ Validado |
| SafeNet eToken | Windows | ⏳ Sin probar |
| YubiKey (PKCS#11) | Windows | ⏳ Sin probar |
| Cualquier token PKCS#11 estándar | Windows | Debería funcionar |
| Feitian ePass2003, SafeNet eToken, OpenSC | macOS 12 o posterior | ⏳ Sin probar |

## Diferencias vs AutoFirma España

| | AutoFirma España 1.9 | FirmadorGDI v1 |
|---|---|---|
| Tamaño | ~80 MB | ~10 MB |
| Runtime | Java 21 requerido | Sin runtime externo |
| URI scheme | `afirma://` | `gdifirma://` (coexiste) |
| Formatos | PAdES + CAdES + XAdES | PAdES |
| Plataformas | Win / Mac / Linux | Windows y macOS |
| UI | Java Swing | Nativa: WPF (tema oscuro) en Windows, AppKit en macOS |
| Visor PDF | Sí | No (está en el sistema de gestión) |
| Licencia | EUPL 1.1 | AGPL v3 |

## Instalación

### Opción 1 — MSI (recomendado)

**[⬇️ Descargar FirmadorGDI (.msi)](https://firmadorgdi.gdilatam.com/FirmadorGDI-latest.msi)** — y ejecutar. No requiere permisos de administrador.

Ese enlace siempre entrega la última versión publicada. Guía de uso paso a paso:
[docs.gdilatam.com — Firmar con token](https://docs.gdilatam.com/usuarios/documentos/firmar-con-token/).

### Opción 2 — Compilar desde fuente

Requiere Go 1.22+ y GCC (CGO).

```bash
# Windows con scoop
scoop install go gcc

git clone https://github.com/GDI-AGPLv3/FirmadorGDI
cd FirmadorGDI

CGO_ENABLED=1 go build -ldflags "-s -w -H windowsgui" -o firmadorgdi.exe ./cmd/firmadorgdi

# Registrar URI scheme (una vez por instalación, sin admin)
.\firmadorgdi.exe --register
```

### macOS

Requiere macOS 12 o posterior y el driver del token instalado (el que entrega el
fabricante). El instalador es un `.pkg` que deja `FirmadorGDI.app` en
`/Applications`; el link `gdifirma://` queda asociado solo.

El `.pkg` **todavía no está publicado** en firmadorgdi.gdilatam.com. Se arma en
una Mac —o lo arma el workflow `macOS` de este repo, que lo deja como artefacto
de la corrida—:

```bash
# Requiere Go 1.26+ y las Command Line Tools de Xcode
git clone https://github.com/GDI-AGPLv3/FirmadorGDI
cd FirmadorGDI
installer/macos/build.sh        # → dist/macos/FirmadorGDI-<version>.pkg
```

Sin firma de Apple, al abrir el `.pkg` descargado macOS avisa que no puede
verificar al desarrollador: se habilita en **Ajustes del Sistema → Privacidad y
seguridad → Abrir igualmente**.

**Si tu organismo tiene GDI en su propio servidor**, un administrador lo autoriza
en esa Mac (el instalador de Windows lo pregunta; el de macOS no):

```bash
sudo mkdir -p "/Library/Application Support/GDILatam/FirmadorGDI"
echo "api.mi-municipio.gob.ar" | sudo tee "/Library/Application Support/GDILatam/FirmadorGDI/HostsAutorizados"
```

## Protocolo

El transporte sigue siendo el de @firma 1.9 —el mismo que usa AutoFirma España—: el backend genera una URI `gdifirma://sign?...` que Chrome entrega al binario, y el binario habla con dos servlets por `POST` form-urlencoded (`op=get` / `op=put`).

Lo que cambió en 1.4.0 es qué se dice por ese transporte. El firmador pide el PIN **primero** y después:

| Paso | Mensaje |
|------|---------|
| 1 | `op=get` → envelope `v="2"` con `mode=digest` (ya **no** trae el PDF) |
| 2 | `op=put` → `CERT:` + certificado DER del token (dispara la preparación en el servidor) |
| 3 | `op=get` en bucle (500 ms → 2 s, hasta 120 s en total) → `PENDING` hasta que el servidor contesta `DIGESTS:` |
| 4 | `op=put` → `SIGS:` con una firma por documento |

`DIGESTS:` y `SIGS:` son JSON en base64url: `[{"id": …, "digest_b64": …}]` y `[{"id": …, "sig_b64": …}]`. La tanda usa exactamente los mismos cuatro pasos con N ids.

⚠️ **1.4.0 no habla con servidores viejos.** Si el envelope trae el PDF (`dat`), el firmador corta con un error que le dice al funcionario que actualicen el sistema: el código que firmaba PDFs se borró.

Referencia técnica: `docs/protocolo-afirma.md` *(próximamente)*.

## Arquitectura interna

```
cmd/firmadorgdi/main.go         entrypoint — orquesta el flujo completo
internal/uri/parse.go           parseo y validación de gdifirma://
internal/storage/client.go      cliente HTTP storage/retriever (@firma)
internal/pkcs11/token.go        PKCS#11: detectar token, login, signer
internal/storage/digest.go      protocolo CERT:/DIGESTS:/SIGS: (GDI-405)
internal/ui/dialog.go           tipos compartidos (TokenInfo, PINResult)
internal/ui/dialog_windows.go   diálogo WPF — tema oscuro (build tag windows)
internal/ui/dialog_darwin.go    diálogo AppKit + recepción del link por Apple Event (build tag darwin)
installer/macos/                .app + .pkg de macOS (build.sh)
installer/                      WiX v7 — MSI sin admin, URI scheme HKCU
```

## Log de depuración

El binario escribe en `%TEMP%\firmadorgdi.log` (Windows) o en
`~/Library/Logs/FirmadorGDI/firmadorgdi.log` (macOS). Útil para soporte.

## Licencia

AGPL v3 — ver [LICENSE](LICENSE).

Copyright (C) 2026 [Tecnología Acuario](https://gdilatam.com).  
Desarrollado por el equipo de [GDI Latam](https://gdilatam.com).  
Dual licensing comercial disponible — contacto: santiago@gdilatam.com
