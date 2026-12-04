# RC147 — candidato de lectura de vigencia (NO desplegar)

Se conserva el enrolamiento y la emisión de atestaciones. Dos rutas POST nuevas `/api/v1/holder-status/challenge` y `/api/v1/holder-status/check` son accesibles sin bearer pero el segundo endpoint exige prueba ECDSA P-256 con la clave registrada, desafío de 30 segundos de un solo uso, identificador de instalación y lista ordenada de hasta 32 referencias firmadas. No emite tokens ni concede acceso. Se rechaza explícitamente el clon sintético actual: no es una aceptación LAB integrada. El desafío vive en una tabla independiente `wallet_provider.wp_holder_status_challenge` (Flyway V14, sin relajar las restricciones de enrolamiento). Requiere límites de tamaño/rate limiting en el ingress y validación PostgreSQL concurrente antes de activar. No modificar V1–V13.

Variables nuevas (sin valores secretos en fuentes):
- `WALLET_HOLDER_STATUS_ENABLED=true` solo en ambiente autorizado, default false.
- `WALLET_CERTIFY_HOLDER_STATUS_TOKEN_URL` URL HTTPS Cognito token endpoint.
- `WALLET_CERTIFY_HOLDER_STATUS_URL` HTTPS, ruta exacta `/v1/certify/mtc/internal/credential-status/holder-check`.
- `WALLET_CERTIFY_HOLDER_STATUS_CLIENT_ID`, `WALLET_CERTIFY_HOLDER_STATUS_CLIENT_SECRET`: cliente M2M exclusivo, scope `mtc-inji-certify/credential.holder-status.read`. No reutilizar cliente de revocación, Verify o administrador. Secret en configuración protegida backend.

Respuesta 200 sin caché, con `challengeId`, `state`, `checkedAt`, `items`. Sin estado ACCREDITED no se consultan ni devuelven referencias; un segundo control de identidad se ejecuta al retornar de Certify. Cualquier error de transporte no equivale a REVOKED. La respuesta del diagnóstico no desbloquea Wallet; MiMoto continúa siendo el circuito de acceso existente. Reconciliar respuestas con MiMoto en despliegue coordinado. No activar AWS todavía.
