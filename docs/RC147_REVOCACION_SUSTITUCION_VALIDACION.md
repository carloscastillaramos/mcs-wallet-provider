# RC147 — ampliación de revocación y sustitución de instalación

Contrato aprobado: `RC147_ACUERDOS_REVOCACION_ENROLAMIENTO.md`.

- Se conserva la autoridad de Certify para las credenciales, y Provider para las instalaciones.
- En `completeFromTrustedEvidence`, con la fila del titular bloqueada, se revocan otras instalaciones activas del titular mediante `EnrollmentService.revoke` en la misma transacción. Se registra `DEVICE_REPLACED` con el UUID de la nueva instalación como correlación. No se copian autorizaciones ni claves. La revocación de credenciales se propaga mediante outbox existente. No hay migración masiva ni DDL nuevo.
- Wallet: sincronizador de foreground independiente de las tarjetas, eventos negativos de consultas autenticadas, merge monotónico de revocación/expiración, actualización de metadatos y detalle, persistencia local del marcador de dispositivo revocado. QR y BLE comprueban estado antes de acciones de presentación/compartición. `dc+sd-jwt` se deniega cuando el contrato institucional de vigencia está habilitado, hasta definir soporte de referencia para este formato. No hay autorización positiva por una consulta de ledger aislada.
- No existe garantía de polling Android con la app suspendida/cerrada. Push queda pendiente. Mantener LAB sintético separado de la acreditación institucional.

## Aceptación de este lote

El ejecutor local valida fuentes exactas y usa PostgreSQL 16 desechable, evidencia biométrica sintética y los tests existentes de wiring/acreditación. El test de sustitución cubre éxito, rechazo/cancelación, rollback y concurrencia. Pruebas TS puras comprueban monotonicidad y eventos. Antes de aplicación se requieren también Jest y el build aislado Android. La aceptación física de estados, historial tras cierre, QR, BLE, presentación, reconexión y seis variantes sigue siendo obligatoria, así como revisión de todas las rutas alternativas y scheduler automático. No equivale a autorización AWS.
