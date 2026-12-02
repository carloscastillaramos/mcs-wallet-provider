# RC113 — Descubrimiento autoritativo de verificadores

POST interno `/api/v1/internal/identity/mimoto/verifier-entities`, con el mismo scope y client-id Cognito dedicado a identidad MiMoto; no se amplía acceso anónimo ni de operadores. Body `installationId`, `keyThumbprint` provenientes del broker autenticado. Resultado `{"entities":["PNP"]}` (códigos ficticios en ejemplos), no-store. Sin migración SQL. Lista máxima 64, sin duplicados, restringida al predicado de instalación y grant vigentes.

Corrección de elegibilidad: `verifyActiveInstallationForStart` exige ausencia de titular. Para verificadores se utiliza el nuevo control de instalación activa CON titular, clave exacta y exclusión del clon LAB de revocación; se consulta adicionalmente estado acreditado autoritativo. No se relaja el inicio de acreditación ni la autorización por operación.

Pruebas dirigidas: `InstitutionalAuthorizationServiceTest`, `MimotoIdentityStatusM2mControllerTest`, `HolderInstallationBindingVerifierTest`, `MimotoIdentityM2mSecurityContractTest`. La lectura es indicativa para UI; la autorización efectiva sigue siendo validada por permisos, generaciones y recheck. La aceptación real de estas nuevas rutas queda pendiente.
