# RC147 — Acuerdos funcionales y criterios de aceptación

Fecha de aprobación: 02/12/2026 (Perú).
Ubicación permanente: `mcs-wallet-provider/docs/RC147_ACUERDOS_REVOCACION_ENROLAMIENTO.md`.
Responsable técnico: Wallet Provider, con contratos transversales de Wallet, Certify, MiMoto y Verify.
Estado: acuerdos aprobados; aceptación integral pendiente. Conservar este documento en el repositorio original de Wallet Provider e incluirlo en la próxima publicación autorizada. Este documento no es un parche ni autoriza despliegues.

## Decisiones aprobadas

- D01: trasladar credenciales revocadas al historial, sin permitir presentación ni compartición.
- D02: sincronización periódica configurable de respaldo cada 300 segundos con Wallet en primer plano, independiente de la pantalla; consulta al iniciar, retornar a primer plano, recuperar conectividad y antes de presentar. Push será un disparador adicional en su bloque posterior; no garantizar polling con app suspendida o cerrada.
- D03: política restrictiva ante falta de confirmación institucional. No tratar un error de conectividad o una referencia desconocida como revocación confirmada ni como vigencia.
- D04: cliente M2M de lectura dedicado, separado de permisos de revocación. Configuración AWS pendiente de coordinación.
- Revocación individual: Certify es fuente de verdad. Al detectar REVOKED, Wallet persiste el estado, actualiza Home, historial y detalle, cierra QR y cancela presentaciones/comparticiones de esa credencial. Las demás credenciales conservan su estado. Una revocación confirmada no se revierte por respuestas antiguas, reinicio o indisponibilidad.
- Revocación de dispositivo: Provider es autoridad de la instalación. La consulta restringida autenticada permite conocer DEVICE_REVOKED sin conceder acceso. Bloquear toda Wallet y cancelar operaciones al detectar la revocación, sin esperar la propagación a Certify. Outbox y worker existentes propagan los eventos con reintento e idempotencia; Certify conserva autoridad sobre estado de credenciales. Verify comprueba vigencia independientemente de Wallet.
- Nuevo enrolamiento: después de completar satisfactoriamente la biometría y el enrolamiento del mismo titular, revocar automáticamente la vinculación anterior. No revocar por inicio, cancelación o resultado biométrico negativo. Implementar activación del nuevo vínculo, revocación de los anteriores y registro de outbox de forma transaccional, consistente ante concurrencia y reintentos. No transferir claves privadas; nueva emisión autorizada para el dispositivo nuevo. No invalidar la licencia física por la mera revocación de la instalación digital.

## Aceptación obligatoria

1. Revocación individual y de dispositivo originadas en operación administrativa autorizada; persistencia, auditoría y propagación comprobadas, incluso con fallo y recuperación de worker.
2. Sincronización centralizada, persistente y observable desde Home, historial, detalle, QR, consentimiento y presentación. Comprobar app cerrada, foreground, retorno, reinicio, pérdida y recuperación de red, respuestas concurrentes y expiración.
3. Bloqueo de todos los canales de presentación/compartición habilitados, incluyendo OpenID4VP, QR, deep links y alternativas. Verificar las seis variantes: A y B SD-JWT/mDL; Especial SD-JWT/mDOC. Validar `dc+sd-jwt` si está habilitado. Verify debe rechazar credenciales revocadas independientemente.
4. Enrolamiento nuevo: biometría válida y transacción exitosa bloquean dispositivo anterior; fallo/cancelación no lo bloquean. Probar concurrencia, idempotencia, titular distinto, reintentos y propagación. Acreditar operación normal del nuevo dispositivo y bloqueo persistente del anterior.
5. Evidencias físicas y regresiones automatizadas permanentes. Preservar las nueve credenciales y firma de Wallet LAB principal; utilizar entorno sintético separado para pruebas destructivas. No presentar evidencias LAB como biometría institucional real.

## Separación de trabajos

Los cambios comunes RC147 ya fueron aplicados a los cuatro repositorios originales (resultado RC147_LOCAL_PRODUCT_SOURCES_APPLIED_PASS). Las brechas de sincronización global, persistencia/actualización de pantallas y canales alternativos aún deben corregirse y aceptarse. La revocación automática por enrolamiento es una funcionalidad nueva aprobada, no implementada ni acreditada por las pruebas anteriores. El incidente CloudHSM RC127 se atenderá en una rama/candidato selectivo independiente, sin resetear, sobrescribir ni publicar los cambios RC147. No se autoriza commit, push, despliegue o alteración de referencias congeladas por este documento.
