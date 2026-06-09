# Cifrado a nivel de cliente — ICBanking / Infocorp

Documentación derivada del análisis del HAR `productodev.infocorpgroup.com.har` y del bundle Angular `main.71a8cb169ec857f2.js` (entorno **Dev-7-QA-Abstracta-Auto-Cloud**).

---

## Resumen ejecutivo

La aplicación web Angular implementa **cifrado simétrico AES-256-CBC** sobre las comunicaciones con `WebServer.Api`. Los payloads se envían como `cipherData` (POST) o `cipherParams` (GET), y las respuestas llegan como `cipherResponse`. La clave se deriva en cada request a partir de los **primeros 21 caracteres** de un token de sesión (o equivalente pre-login).

Adicionalmente, muchos requests aplican **compresión gzip** antes del cifrado, indicada por un header separado.

**No se usa RSA** para el cifrado principal de API; RSA/node-forge está presente en el bundle para otros fines (firmas, certificados).

---

## Arquitectura

```mermaid
sequenceDiagram
    participant App as Cliente Angular
    participant Interceptor as HTTP Interceptor
    participant CT as ComunicationTools
    participant API as WebServer.Api

    App->>Interceptor: Request (JSON)
    Interceptor->>Interceptor: ¿Comprimir? (gzip)
    Interceptor->>CT: protectCom(data, seed)
    CT->>CT: SHA-256(seed) → key
    CT->>CT: AES-256-CBC encrypt
    Interceptor->>API: POST {"cipherData":"..."} + headers
    API-->>Interceptor: {"cipherResponse":"..."}
    Interceptor->>CT: undoProtectCom(response, seed)
    CT->>CT: AES-256-CBC decrypt
    Interceptor->>Interceptor: ¿Descomprimir? (gunzip)
    Interceptor-->>App: JSON plano
```

### Componentes clave

| Componente | Ubicación en código | Responsabilidad |
|------------|---------------------|-----------------|
| `General.Classes.ComunicationTools` | Módulo `0xe936` del bundle | Cifrado/descifrado AES |
| HTTP Interceptor | Servicio de comunicación Angular | Headers, compresión, envoltura `cipherData`/`cipherParams` |
| `prepareRequestMessage()` | Interceptor | Serializa, comprime y cifra el body |
| `getAuthTokenForEncryption()` | Interceptor | Obtiene el seed (21 chars) para derivar la clave |
| `mustProtectRequest()` | Interceptor | Decide si un endpoint se cifra |
| `mustCompressRequest()` | Interceptor | Decide si se aplica gzip |

---

## Headers HTTP

### Request (cliente → servidor)

| Header | Valor típico | Descripción |
|--------|--------------|-------------|
| `X-Protected-Communication` | `true` | El body o query params van cifrados |
| `X-Compressed-Communication` | `true` | El payload fue comprimido con gzip antes de cifrar |
| `X-Auth-Token` | `H4sIAAAAAAAAC...` | Token de autenticación (JSON gzip + base64). Presente post-login |
| `X-ICBanking-Session` | Base64 | `sessionId#fecha#userAgent` |
| `X-Channel` | `1` | Canal web |
| `Content-Type` | `application/json` | Siempre JSON (con `cipherData` dentro) |

### Response (servidor → cliente)

| Header | Valor típico | Descripción |
|--------|--------------|-------------|
| `x-protected-communication` | `active` | Confirma que la comunicación cifrada está activa |
| `x-compressed-communication` | `active` | Confirma compresión activa |
| `x-auth-token` | `H4sIAAAAAAAAC...` | Token actualizado (p. ej. tras `SignIn`) |
| `x-icbanking-session` | Base64 | Sesión del servidor |
| `x-session-expiration-time` | `0` o timestamp | Expiración de sesión |
| `access-control-expose-headers` | Lista de headers | Incluye los headers de sesión/cifrado |

### Formato de `X-ICBanking-Session` (decodificado)

```
{sessionId}#{fecha}#{userAgent}
```

Ejemplo del HAR:

```
91b6d302-c816-4d33-9e10-4bd3a26551c0#6/9/2026 2:11:09 PM#Mozilla/5.0 (Windows NT 10.0; Win64; x64) ...
```

### Formato de `X-Auth-Token` (decodificado)

Es JSON comprimido con gzip y codificado en base64. Tras descomprimir:

```json
{
  "validTo": "739775.14:36:10.0865262",
  "validFrom": "739775.14:11:10.0865262",
  "claims": { "isDictionary": true, "data": [] },
  "isPersistent": false,
  "context": {
    "ver": 1,
    "ch": 0,
    "session": "91b6d302-c816-4d33-9e10-4bd3a26551c0",
    "userIdentity": "f61595ee-c113-4c93-bea4-e3dcad1cb1f2",
    "userName": "persona1",
    "siteName": "Apellido clientePersona",
    "lang": 2,
    "phone": "099123456"
  }
}
```

---

## Formato de mensajes cifrados

### POST — body cifrado

```json
{
  "cipherData": "<base64( IV[16] + ciphertext )>"
}
```

La URL puede incluir `?reqId=NNN` como correlación de request (no es parte del cifrado).

### GET — parámetros cifrados

Los query params se cifran y se envían como:

```
/api/Authorization/SiteMap?cipherParams=<base64>
```

Ejemplo del HAR:

```
GET /api/Authorization/SiteMap?cipherParams=Lj%2BO6TY3Ea1qGOO%2BZauw1VwQRpw%2B...
GET /api/AdvertisingGroups/GetAdvertisingForPlaceholder?cipherParams=DXZ3itmTIIoPAkb0...
```

### Response cifrada

```json
{
  "cipherResponse": "<base64( IV[16] + ciphertext )>"
}
```

---

## Algoritmo de cifrado

### Parámetros criptográficos

| Parámetro | Valor |
|-----------|-------|
| Algoritmo | **AES-256-CBC** |
| Tamaño de clave | 256 bits (32 bytes) |
| IV | 16 bytes aleatorios por mensaje |
| Padding | PKCS7 |
| Encoding de salida | Base64 |
| Estructura del blob | `IV (16 bytes) ‖ ciphertext` |

### Derivación de clave (`getParams`)

```
seed = primeros 21 caracteres del token de sesión
key  = SHA-256(seed) → digest hexadecimal (64 caracteres)
```

El seed se obtiene con esta prioridad (`getAuthTokenForEncryption`):

1. Header `X-Auth-Token` (post-login)
2. Header OTA token (`otaTokenHeaderName`)
3. Header session ID token (si `infocorpFeatureFlagSessionInHeaderIsEnabled`)
4. `context.toString()` — GUID generado en el cliente (pre-login)

```javascript
seed = token.substring(0, 21);  // 0x15 = 21 en el código
key  = crypto.createHash('sha256').update(seed).digest('hex');
```

### Pseudocódigo — cifrado (`protectComI`)

```javascript
function encrypt(plaintext, seed) {
  const key    = sha256(seed).digest('hex');
  const iv     = crypto.randomBytes(16);
  const cipher = crypto.createCipheriv('aes-256-cbc', key, iv);
  const encrypted = Buffer.concat([
    iv,
    cipher.update(plaintext, 'utf8'),
    cipher.final()
  ]);
  return encrypted.toString('base64');
}
```

### Pseudocódigo — descifrado (`undoProtectComI`)

```javascript
function decrypt(cipherBase64, seed) {
  const key = sha256(seed).digest('hex');
  const buf = Buffer.from(cipherBase64, 'base64');
  const iv  = buf.slice(0, 16);
  const decipher = crypto.createDecipheriv('aes-256-cbc', key, iv);
  const plain = Buffer.concat([
    decipher.update(buf.slice(16)),
    decipher.final()
  ]);
  return plain.toString('utf8');
}
```

### Análisis estructural del HAR

Los `cipherData` decodificados cumplen:

- Longitud total múltiplo de 16 bytes (bloques AES)
- Primeros 16 bytes = IV aleatorio
- Resto = ciphertext

| Endpoint | Bytes decodificados | Bloques AES |
|----------|---------------------|-------------|
| `UserImageForLogin` | 192 | 12 |
| `SignIn` | 256 | 16 |
| `GetAuthenticationConfigurationItems` | 272 | 17 |
| `Users/Products` | 496 | 31 |
| `TaskProcessing/RecentBatches` | 752 | 47 |

---

## Compresión (capa adicional)

La compresión es **independiente** del cifrado y se controla con headers propios.

### Orden de transformación

```
REQUEST:  objeto JS → JSON.stringify → [gzip] → AES encrypt → {"cipherData": "..."}
RESPONSE: {"cipherResponse": "..."} → AES decrypt → [gunzip] → JSON.parse
```

### Headers de compresión

| Header request | Valor |
|----------------|-------|
| `X-Compressed-Communication` | `true` |

| Header response | Valor |
|-----------------|-------|
| `x-compressed-communication` | `active` |

El `content-encoding: gzip` en las respuestas HTTP es la compresión a nivel transporte del servidor IIS/ASP.NET, distinta de la compresión de aplicación indicada por `X-Compressed-Communication`.

---

## Endpoints y alcance del cifrado

### Reglas de aplicación

- **Por defecto**: los endpoints de `WebServer.Api` se cifran si `mustProtectRequest()` lo determina según `AppSettings`.
- **Exclusiones**: rutas en `nonSensitiveOperationsPaths` no se cifran aunque la protección esté habilitada globalmente.
- **Compresión**: rutas en `sensitiveOperationsPaths` pueden forzar o excluir compresión.

### Endpoints cifrados observados en el HAR

| Fase | Endpoints |
|------|-----------|
| Pre-login | `Authentication/UserImageForLogin` |
| Login | `General/SignIn`, `Authentication/GetAuthenticationConfigurationItems`, `Authentication/ValidateSecurityDevice` |
| Configuración | `ConfigurationItems/ConfigurationItemsPublic`, `ConfigurationItems/ConfigurationItems`, `Scheduling/GetSchedulingConfigsByFeatures` |
| Post-login | `Authorization/SiteMap`, `Surveys/GetPendingSurveys`, `Messaging/UnreadMessages`, `Clients/AccountOfficer`, `PersonalFinance/GetModuleStatus`, `Common/ExchangeRates` |
| Productos | `Users/Products`, `Accounts/Account`, `Accounts/ScheduledSaving`, `CreditCards/CreditCard`, `PrepaidCards/PrepaidCard` |
| Otros | `TaskProcessing/*`, `Logging/WritePresentationErrorEntry` |

### Endpoints GET con `cipherParams`

- `GET /api/Authorization/SiteMap?cipherParams=...`
- `GET /api/AdvertisingGroups/GetAdvertisingForPlaceholder?cipherParams=...`

### Recursos no cifrados

Los assets estáticos de la UI no pasan por el esquema de cifrado:

- `ngsw.json` (service worker)
- Fuentes (`.woff`)
- Imágenes (`.png`, `.svg`, `.jpeg`)
- `GET /api/Common/RawImages/{id}` (imágenes binarias)

---

## Flujo completo en el HAR capturado

```mermaid
sequenceDiagram
    participant C as Cliente
    participant API as API

    Note over C: Seed = GUID cliente (21 chars)
    C->>API: POST UserImageForLogin {"cipherData":"..."}
    API-->>C: {"cipherResponse":"..."} + x-protected-communication: active

    C->>API: POST SignIn {"cipherData":"..."}
    API-->>C: {"cipherResponse":"..."} + X-Auth-Token

    Note over C: Seed = X-Auth-Token[0:21]
    C->>API: POST GetAuthenticationConfigurationItems
    C->>API: POST ValidateSecurityDevice
    C->>API: GET SiteMap?cipherParams=...
    C->>API: POST Users/Products, Accounts/Account, etc.
```

### Seeds observados

| Momento | Fuente del seed | Valor (ejemplo) |
|---------|-----------------|-----------------|
| Pre-login | `context.toString()` (GUID cliente) | No expuesto directamente en el HAR |
| Post-login | `X-Auth-Token[:21]` | `H4sIAAAAAAAACq1Sy07jM` |
| Sesión decodificada | `X-ICBanking-Session` | `91b6d302-c816-4d33-9e10-4bd3a26551c0` |

---

## Ejemplos del HAR

### Request cifrado — SignIn

**Headers:**
```
X-Protected-Communication: true
X-Compressed-Communication: true
X-Channel: 1
Content-Type: application/json
```

**Body:**
```json
{
  "cipherData": "GM31r6eoburSzUjN+43GOs2AI3z+P/kTFn65WGotJmDDroHqWkFy/PdqClGPVEseLm2x8V+hQmvH6aT2MFpCHHhzwC0XF3TFsuF/HuYQNzApb/PQNErHrMyTYtvmGdMoN1ORH2X7naChGAKO/0qlwImk7Xt7GprYnIxO6CKKAX1qUwiRg09T/fZxLLuQCwde8pGqFjqPnQICk4vdclRViQ9cxukkrZ0jPNoPJKVt3I2V7x9U/R6K5vu2DJ44iftuYaJPiElNmwhS4Lq+SyIza3Do3V0VQt5Q1u6HDoZRpapT7QnN/mL4FzDnYK63G9nRAzVYdJN8/48Hnt69+/hsaA=="
}
```

**Response:**
```json
{
  "cipherResponse": "jdyM0NR/hYWLcEa7IjDUyMqwH3yORcxCelNwuT7r4rw0w0rT8qYEVS5Mk86q7QL0LHVBAJd9AIQZc3KpLJJfOYqw52Zv6HiW+Wx7M7BAWaRRK7tJ9AcuRnvW7/yC0p+v77zKWcF6kTgPOU6HNt/V7uSaVh9pTyZ5VRBQXZ+MIQP93ulg5RLGUBGrp1ty1Q25Oy7Ppmx2dZ7Wu3ZhJICij+A2NJQECSv1+sMdcUACXsTpQovTSEdUvfIGdNh3icWYPRBtt0dT0w08e/PeNUpIK3ItyV7M8ffI4kuQUeGE8niVDZSz9puaMjcXgOLBXGbc//7UUu3XbQRSLKxZm9lvTwkqAT5Wbxe+BlzFd1Xknq4C9T7lffjSGrCw3SzvR4jyjKtxSjtioQWz66kzX+VR7Fp/vMqFGdn8DVRuEXD0Y+Dyc1hkCgTHLuhfxVhw+Ax2abcRMT7tfly3f/FVkpEtxlrIZkVx7x2h3Q3xjkR4FPFwdldNDRm7TXZsE9PHU29rPniheV3WLkTD/fJHJlvBq57G5qDneP1RXcL53iJkuH49d7KVC745E1pcMSWrdPdq"
}
```

**Response headers relevantes:**
```
x-auth-token: H4sIAAAAAAAACq1Sy07jMBT9FeuuQEraOE9iVgwzvKlAVJSHWTjxbfE0taPYQEvVf0dJ2hHsR94c+x7f43N81/AuKiXHBhhkUZ5lyYDGLEoZDQbBQZqEaQhezzlpzOIHi9KfrLISamGBrUHZ36p0ymjRrIC55g09kMIJYM8vGw+UvcHGKutQO2BTUVn0oDTa4dIBgzWH...
x-protected-communication: active
x-compressed-communication: active
```

### Request autenticado — post SignIn

**Headers adicionales:**
```
X-Auth-Token: H4sIAAAAAAAACq1Sy07jMBT9FeuuQEraOE9iVgwzvKlAVJSHWTjxbfE0taPYQEvVf0dJ2hHsR94c+x7f43N81/AuKiXHBhhkUZ5lyYDGLEoZDQbBQZqEaQhezzlpzOIHi9KfrLISamGBrUHZ36p0ymjRrIC55g09kMIJYM8vGw+UvcHGKutQO2BTUVn0oDTa4dIBgzWH...
X-ICBanking-Session: OTFiNmQzMDItYzgxNi00ZDMzLTllMTAtNGJkM2EyNjU1MWMwIzYvOS8yMDI2IDI6MTE6MDkgUE0jTW96aWxsYS81LjAgKFdpbmRvd3MgTlQgMTAuMDsgV2luNjQ7IHg2NCkgQXBwbGVXZWJLaXQvNTM3LjM2IChLSFRNTCwgbGlrZSBHZWNrbykgQ2hyb21lLzE0OS4w
```

---

## Librerías utilizadas

El bundle incluye un polyfill de **Node.js crypto** (crypto-browserify) y **node-forge**:

| Librería | Uso en el bundle |
|----------|------------------|
| `crypto.createCipheriv` / `createDecipheriv` | Cifrado AES-256-CBC |
| `crypto.createHash` | Derivación de clave SHA-256 |
| `crypto.randomBytes` | Generación de IV |
| `Buffer` | Manipulación binaria (IV + ciphertext) |
| `node-forge` | RSA, certificados (no usado en cipherData principal) |

Strings ofuscadas decodificadas del módulo `ComunicationTools`:

| String ofuscado | Valor real |
|-----------------|------------|
| `100,104,118,48,53,56,57,48,102,101,102,` | `aes-256-cbc` |
| `118,107,100,53,56,57,` | `sha256` |
| `102,117,104,100,119,104,70,108,115,107,104,117,108,121,` | `createCipheriv` |
| `99,114,101,97,116,101,72,97,115,104,` | `createHash` |
| `114,97,110,100,111,109,66,121,116,101,115,` | `randomBytes` |
| `98,97,115,101,54,52,` | `base64` |
| `49,54,` | `16` (tamaño IV) |

---

## Configuración de aplicación (AppSettings)

Parámetros relevantes encontrados en el bundle:

| Setting | Descripción |
|---------|-------------|
| `protectedCommunicationHeaderName` | `X-Protected-Communication` |
| `compressCommunicationHeaderName` | `X-Compressed-Communication` |
| `authenticationTokenHeaderName` | `X-Auth-Token` |
| `sessionIdCookieName` | `ICBankingSessionId` |
| `infocorpFeatureFlagSessionInHeaderIsEnabled` | `true` — habilita session ID en header |
| `nonSensitiveOperationsPaths` | Rutas excluidas del cifrado |
| `sensitiveOperationsPaths` | Rutas con reglas de compresión |
| `channelHeaderName` | `X-Channel` |

---

## Duplicación de requests en el HAR

El HAR contiene **97 entradas** pero muchas son **duplicados** del mismo request:

- Uno iniciado por la página (`_fromType: xhr`)
- Otro por el **Service Worker** de Angular (`ngsw.json`)

Mismo `cipherData`, mismo `reqId` → no implica doble cifrado, solo doble captura.

---

## Errores observados

| Request | Status | Causa probable |
|---------|--------|----------------|
| `POST Messaging/UnreadMessages` (reqId 292, 293) | **401** | Sesión expirada o token inválido |
| `POST Logging/WritePresentationErrorEntry` (reqId 294, 295) | 200 | Log del error de sesión en el cliente |

---

## Implicaciones para testing / automatización

### Para replicar requests cifrados

1. Obtener o generar el **seed** (21 caracteres):
   - Pre-login: GUID de sesión del contexto de la app
   - Post-login: primeros 21 chars del `X-Auth-Token`
2. Derivar clave: `SHA-256(seed).hexdigest()`
3. Cifrar payload: AES-256-CBC con IV aleatorio de 16 bytes
4. Codificar: `base64(IV + ciphertext)`
5. Enviar con headers `X-Protected-Communication: true` y, si aplica, `X-Compressed-Communication: true`

### Para descifrar responses del HAR

1. Extraer `cipherResponse` del body
2. Usar el mismo seed que se usó en el request correspondiente
3. `base64_decode` → separar IV (16 bytes) + ciphertext
4. Descifrar con AES-256-CBC y la clave derivada
5. Si aplica, descomprimir gzip el resultado

### Limitación

Sin el **GUID de sesión pre-login** generado en el cliente, no es posible descifrar los primeros requests (`UserImageForLogin`, `SignIn`) únicamente con datos del HAR. A partir de `SignIn`, el seed es reproducible desde `X-Auth-Token[:21]`.

---

## Referencias de archivos

| Archivo | Contenido |
|---------|-----------|
| `productodev.infocorpgroup.com.har` | Captura HTTP completa (97 requests) |
| `main.71a8cb169ec857f2.js` | Bundle Angular ofuscado con `ComunicationTools` |
| `requests-list.md` | Lista de todos los requests del HAR |

---

*Generado a partir del análisis del HAR y del bundle JS del entorno `productodev.infocorpgroup.com/Dev-7-QA-Abstracta-Auto-Cloud`.*
