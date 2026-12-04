# RC148 — Identidad del artefacto y política institucional (candidato)

Desde la raíz de este repositorio, después de consolidación/commit autorizado y checkout limpio:




En AWS configurar explícitamente `MTC_DEPLOYMENT_PROFILE=QA` o `PRD`. El inicializador verifica la identidad y los flags antes de crear beans. El log PASS solo acredita la política de arranque, no disponibilidad de dependencias ni aceptación E2E. Flags requeridos (propiedades efectivas Spring, algunos mapeados desde variables de entorno por application.yml):

- `wallet.cognito.enabled` = true
- `wallet-provider.portal.enabled` = true
- `wallet-provider.verifier-m2m.enabled` = true
- `wallet-provider.identity.enabled` = true
- `WALLET_IDENTITY_ENABLED` = true
- `wallet-provider.identity.mimoto-m2m.enabled` = true
- `wallet-provider.identity.certify-m2m.enabled` = true
- `wallet-provider.identity.credential-binding.enabled` = true
- `WALLET_IDENTITY_KEY_ATTESTATION_REQUIRED` = true
- `WALLET_CERTIFY_CREDENTIAL_REVOCATION_ENABLED` = true
- `WALLET_HOLDER_STATUS_ENABLED` = true
- `MTC_RC121_INSTITUTIONAL_SDJWT_ENABLED` = true
- `mtc.verifier.recheck.enabled` = true

Exclusivos LAB (ausentes o false):
- `MTC_LAB_LOCAL_ONLY`
- `MTC_LAB_AUTHORIZATION_ENABLED`
- `MTC_LAB_ISSUANCE_ENABLED`
- `MTC_LAB_REGISTRATION_ENABLED`
- `MTC_LAB_REMOTE_POP_ENABLED`
- `MTC_LAB_RENEWAL_ENABLED`
- `MTC_LAB_CERTIFY_M2M_ENABLED`
- `MTC_LAB_VERIFIER_M2M_ENABLED`

Opcionales, reportados sin exigir activación: wallet-provider.diagnostics-sync.enabled

No activar LAB en AWS; no habilita mDL/mDOC institucional ni Firebase. Los secretos, endpoints y certificados quedan bajo las validaciones existentes de cada servicio. Los perfiles QA/PRD deben conservar sus configuraciones reales.

## Contrato de build institucional

Sustituir el paso de compilación del pipeline por una única invocación desde la raíz del checkout limpio. No ejecutar el wrapper como paso separado ni proporcionar revisión vía variable de despliegue.

```bash
python3 tools/mtc_build.py --release RC148 \
  --expected-revision "$APPROVED_COMMIT" \
  --artifact "target/mcs-wallet-provider.jar" -- mvn -B -DskipTests package
```

APPROVED_COMMIT debe proceder del manifiesto aprobado (SHA completo). Ajustar la ruta de artefacto al nombre real; debe ser una salida nueva dentro del checkout. No publicar si el wrapper falla. El wrapper incorpora identidad, ejecuta el build y verifica el artefacto. Los builds sin wrapper no constituyen entregas institucionales. Mantener configuración de firma, dependencias y parámetros aprobados; el APK requiere apksigner en PATH. La verificación de firma no identifica por sí sola al firmante institucional: cotejar certificado aprobado en CI. Para imágenes, registrar digest y extraer el JAR/árbol del contenedor para comprobar correspondencia. No usar tags como prueba.
