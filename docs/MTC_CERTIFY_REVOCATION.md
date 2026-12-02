# MTC — Propagación de revocaciones a Certify (rc60)

Provider conserva autoridad sobre instalaciones, enrolamiento y verificadores. Certify conserva autoridad sobre las credenciales. Se entrega V10 Flyway, sin alterar V1–V9.

La revocación de instalación en EnrollmentService inserta la notificación en `wallet_provider.wp_certify_revocation_outbox` dentro de la misma transacción. La migración agrega notificaciones para instalaciones ya revocadas. El trabajador programado toma una fila con SKIP LOCKED, lease de 60 s, HTTP fuera de la transacción y reintentos persistentes con espera creciente de hasta 900 s. La confirmación se condiciona al lease para impedir que un trabajador vencido marque el trabajo de otro. La operación de Certify es idempotente. No borrar pendientes ni marcar entrega por un HTTP distinto de 204 no-store.

La entrega es eventualmente consistente: mientras una notificación esté pendiente, una emisión de un dispositivo revocado podría seguir figurando activa en Certify. Debe controlarse el atraso y la disponibilidad de la cola. No se garantiza revocación instantánea distribuida; no se confunde revocación del dispositivo titular con la del verificador ni con cancelación del documento físico. La cola no contiene DNI, token o clave. No se purgan tombstones automáticamente.

## Variables nuevas

```properties
WALLET_CERTIFY_CREDENTIAL_REVOCATION_ENABLED=true
WALLET_CERTIFY_REVOCATION_TOKEN_URL=<token HTTPS>
WALLET_CERTIFY_REVOCATION_URL=https://<certify>/v1/certify/mtc/internal/credential-status/revoke-installation
WALLET_CERTIFY_REVOCATION_CLIENT_ID=<cliente exclusivo Provider>
WALLET_CERTIFY_REVOCATION_CLIENT_SECRET=<secret gestionado>
WALLET_CERTIFY_REVOCATION_INTERVAL_MS=5000
```

Scope fijo `mtc-inji-certify/credential.device.revoke`. El cliente de revocación no es el cliente que Certify usa para consultar a Provider durante la emisión. La nueva opción también exige que el endpoint de autorización de emisión devuelva la instalación acreditada mediante header `X-MTC-Issuance-Installation`. Mantener guardias de identidad/atestación/Cognito y los scopes M2M existentes. No activar el trabajador sin Certify preparado. Antes de habilitar emisión gestionada, verificar que la asociación por proof/nonce funciona y que la cola histórica se ha entregado. Nunca editar el estado de instalación directamente en BD para operaciones reales.

Observación operativa (consulta solo lectura):

```sql
SELECT count(*) FILTER (WHERE delivered_at IS NULL) AS pendientes,
       min(created_at) FILTER (WHERE delivered_at IS NULL) AS pendiente_mas_antigua,
       max(attempts) FILTER (WHERE delivered_at IS NULL) AS max_reintentos
FROM wallet_provider.wp_certify_revocation_outbox;
```

Validación en laboratorio: `docs/laboratorio/RC60.md`. La prueba de entrega real entre los tres servicios con los nuevos clientes aún debe acreditarse antes de activar las opciones.

## Aceptación dirigida RC61

El caso de laboratorio registra y aprueba por la API administrativa una revocación global de instalación sintética; induce un fallo HTTP en la entrega de la notificación, verifica la fila pendiente y el reintento del trabajador real, y observa su entrega a Certify. La credencial asociada debe dejar de ser aceptada en Verify. No se crea un nuevo servicio. La recuperación ante caída del proceso durante una entrega y la homologación institucional quedan fuera de esta prueba; el resultado no garantiza revocación instantánea. Véase `docs/laboratorio/RC61.md`.
