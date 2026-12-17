# AuthService

Microservice for FitLife Digital responsible for the **Identity & Access** bounded context: user authentication, BCrypt password hashing, JWT token issuance, role-based access control (`Member`, `Trainer`, `Admin`), admin user management, and initial admin seeding.

Built with **.NET 10**, **MongoDB**, **HashiCorp Vault**, **BCrypt**, **JWT Bearer auth**, and **NLog + Loki**.

## Responsibilities & Domain Rules

* Authenticates users by email (case-insensitive lookup) and password, issuing HS256-signed JWTs valid for 60 minutes.
* Manages `User` accounts and `Role` (`Member`, `Trainer`, `Admin`) in MongoDB with a unique case-insensitive email index.
* Enforces domain invariants in `User`:
  * Valid email address format (`MailAddress.TryCreate`).
  * Non-whitespace `PasswordHash`.
  * Defined `Role` enum value.
  * Valid MongoDB `ObjectId` `MemberId` is required for `Role.Member`; non-members always store `MemberId = null`.
* Verifies member existence synchronously against `MemberService` (`GET api/members/{memberId}`, forwarding the Admin JWT) before creating a `Member` login account.
* Rejects unknown JSON properties on `LoginRequest` and `CreateUserRequest` (`JsonUnmappedMemberHandling.Disallow`) and enforces string-only enum values (`allowIntegerValues: false`).
* Prevents admins from deleting their own account (`400 CANNOT_DELETE_SELF`).
* Seeds an initial `Admin` account at startup when `ADMIN_EMAIL` and `ADMIN_PASSWORD` are provided (idempotent; skips if the email already exists).

## Architecture & Dependencies

| Component | Details |
| :--- | :--- |
| **Runtime** | ASP.NET Core Web API (`net10.0`) |
| **Database** | MongoDB (hardcoded database `AuthDb`, collection `users`, unique index `unique_email` with `"en"` secondary collation) |
| **Password Hashing** | `BCrypt.Net-Next` (`4.2.0`), rejecting passwords longer than 72 UTF-8 bytes |
| **Sync HTTP Client** | Typed `HttpClient` (`MemberServiceClient`) with 5s timeout and `AllowAutoRedirect = false` |
| **Secrets & Auth** | HashiCorp Vault KV v2 (`secret/jwt` → `Issuer`, `Secret`), JWT Bearer (`fitlife-api` audience, `MapInboundClaims = true`) |
| **Logging** | NLog to console, JSON file (`${basedir}/logs/AuthService-log.json`), and Loki (`http://loki:3100`, label `app=AuthService`) |
| **API Docs** | Built-in OpenAPI (`MapOpenApi()`), enabled in `Development` |

### JWT Token Details (`JwtService`)

* **Algorithm:** `HS256` (`HmacSha256`) using the symmetric key from Vault (`secret/jwt` → `Secret`).
* **Issuer & Audience:** `Issuer` from Vault; audience hardcoded to `"fitlife-api"`.
* **Lifetime:** 60 minutes (`expiresIn: 3600`).
* **Claims:** `sub` (`User.Id`), `email` (`User.Email`), `role` (`User.Role.ToString()`), and `memberId` (`User.MemberId`, included **only** for `Role.Member` when non-null).

## API Endpoints

All `/api/auth` endpoints use `ProblemDetails` JSON for errors. Enums are serialized and parsed strictly as strings (`Member`, `Trainer`, `Admin`).

| Method | Route | Access | Description | Responses |
| :--- | :--- | :--- | :--- | :--- |
| `POST` | `/api/auth/login` | Anonymous | Authenticate with email/password and receive a JWT | `200`, `400`, `401` |
| `GET` | `/api/auth/me` | Any authenticated | Get the currently authenticated user's profile (re-queried from MongoDB) | `200`, `401` |
| `GET` | `/api/auth/users` | `Admin` | List all user accounts sorted by `email` (no password hashes) | `200`, `401`, `403` |
| `POST` | `/api/auth/users` | `Admin` | Create a new user account; verifies `memberId` against `MemberService` for `Member` role | `201`, `400`, `401`, `403`, `409`, `503` |
| `DELETE` | `/api/auth/users/{id}` | `Admin` | Delete a user account (cannot delete own account) | `204`, `400`, `401`, `403`, `404` |
| `GET` | `/health` | Anonymous | Checks MongoDB (`ping`) and Vault (`secret/jwt`) with a 5s timeout | `200`, `503` |

### Request & Response Payloads

**Login** (`POST /api/auth/login`):
```json
{
  "email": "admin@fitlife.dk",
  "password": "YourPassword123!"
}
```
Response (`TokenResponse`, `200 OK`):
```json
{
  "accessToken": "<JWT>",
  "tokenType": "Bearer",
  "expiresIn": 3600
}
```

**Create User** (`POST /api/auth/users`):
```json
{
  "email": "member@fitlife.dk",
  "password": "StrongPassword123!",
  "role": "Member",
  "memberId": "6750c0f1a2b3c4d5e6f70822"
}
```
Response (`UserResponse`, `201 Created`, `Location: /api/auth/users/{id}`):
```json
{
  "id": "6750c0f1a2b3c4d5e6f70811",
  "email": "member@fitlife.dk",
  "role": "Member",
  "memberId": "6750c0f1a2b3c4d5e6f70822",
  "createdAt": "2026-12-17T10:00:00Z"
}
```

### Error Format & Codes

`AuthController` returns `ProblemDetails` JSON with `type` (`https://fitlife.dk/errors/<kebab-case-code>`), `title`, HTTP `status`, and a machine-readable `code` extension:

| Code | HTTP Status | Reason |
| :--- | :--- | :--- |
| `VALIDATION_ERROR` | `400` | Invalid role, invalid/missing `memberId`, or password over 72 UTF-8 bytes |
| `MEMBER_NOT_FOUND` | `400` | `MemberService` returned `404` for the provided `memberId` |
| `CANNOT_DELETE_SELF` | `400` | Admin attempted to delete their own account |
| `INVALID_CREDENTIALS` | `401` | Unknown email or wrong password on login |
| `UNAUTHORIZED` | `401` | Missing/invalid Bearer token, missing user identity claim, or deleted user on `/me` |
| `USER_NOT_FOUND` | `404` | No user found with the given ID on delete |
| `EMAIL_TAKEN` | `409` | An account with the email already exists (checked before insert and on duplicate-key error) |
| `MEMBER_SERVICE_UNAVAILABLE` | `503` | `MemberService` request failed or timed out (5s limit) |

## Configuration

| Environment Variable / Setting | Default | Required | Purpose |
| :--- | :--- | :--- | :--- |
| `VAULT_ADDR` | — | Yes | HashiCorp Vault address (checked at startup) |
| `VAULT_TOKEN` | — | Yes | Vault token used to read `secret/jwt` (checked at startup) |
| `MongoDB__ConnectionString` (`MongoDB:ConnectionString`) | — | Yes | MongoDB connection URI (database name is hardcoded to `AuthDb`) |
| `MemberService__BaseUrl` (`MemberService:BaseUrl`) | `http://localhost:5004/` | Recommended | Base URL for `MemberService` (used to validate `memberId` when creating `Member` users) |
| `ADMIN_EMAIL` | — | Optional | Email for the initial seeded `Admin` account (skipped if unset) |
| `ADMIN_PASSWORD` | — | Optional | Password for the seeded `Admin` account (8 chars min, 72 UTF-8 bytes max) |

Vault must contain a KV v2 secret at mount `secret`, path `jwt` with keys `Issuer` and `Secret`.

## Local Development

**Prerequisites:** .NET 10 SDK, MongoDB, HashiCorp Vault (with `secret/jwt`), and `MemberService` (when creating `Member` accounts).

```bash
# Restore and build
dotnet restore
dotnet build --no-restore

# Run unit tests
dotnet test --no-build --verbosity normal

# Run locally (HTTP: http://localhost:5279, HTTPS: https://localhost:7242)
dotnet run --project src/AuthService
```

### Docker

The `Dockerfile` uses a multi-stage `.NET 10` build, exposes port `8080` (`ASPNETCORE_HTTP_PORTS=8080`), creates a writable `/app/logs` directory, and runs as non-root (`USER $APP_UID`).

```bash
docker build -t auth-service .
docker run -p 5279:8080 \
  -e VAULT_ADDR="https://vault:8200" \
  -e VAULT_TOKEN="<token>" \
  -e MongoDB__ConnectionString="mongodb://mongodb:27017" \
  -e MemberService__BaseUrl="http://memberservice:8080/" \
  -e ADMIN_EMAIL="admin@fitlife.dk" \
  -e ADMIN_PASSWORD="<strong-password>" \
  auth-service
```

## Tests

The test suite (`tests/AuthService.Tests`) uses **MSTest 4.0.2** and **Moq 4.21.0** with method-level parallelization (`MSTestSettings.cs`).

* **28 unit test methods** (+ 1 empty template placeholder `Test1.cs`):
  * `AuthControllerTests` (14): login success/wrong password/unknown email, create user/duplicate email/missing `memberId`, `MemberService` `200`/`404`/`503` handling and Bearer token forwarding, `/me`, `GetAllUsers` sorting, and `DeleteUser` (success, `404`, self-delete protection).
  * `JwtServiceTests` (7): token generation, `role`/`memberId` claims, issuer/audience, 60-minute expiry, and signature validation.
  * `PasswordServiceTests` (3): BCrypt hashing, valid verification, and wrong password rejection.
  * `UserTests` (4): valid `Admin`/`Member` creation, missing `memberId` rejection for `Member`, and invalid email rejection.

> `AdminSeeder`, `HealthController`, and MongoDB repository integration are not covered by automated tests yet.

## CI/CD

GitHub Actions (`.github/workflows/ci.yml`) runs on pushes and pull requests to `develop` and `main`:

1. **`build-and-test`:** Installs .NET `10.0.x`, restores, builds, and runs `dotnet test --no-build --verbosity normal`.
2. **`docker` (on `push` only):** Builds and pushes `ghcr.io/<repo-lowercase>:<branch-name>` to GitHub Container Registry.

## Project Structure

```text
AuthService/
├── .github/workflows/ci.yml
├── src/AuthService/
│   ├── Clients/             # MemberServiceClient
│   ├── Controllers/         # AuthController, HealthController (+ template WeatherForecastController)
│   ├── Domain/              # Role, User
│   ├── Dtos/                # LoginRequest, CreateUserRequest, TokenResponse, UserResponse
│   ├── Repositories/        # IUserRepository, UserRepository (MongoDB)
│   ├── Services/            # AdminSeeder, JwtService, PasswordService
│   ├── NLog.config
│   └── Program.cs
├── tests/AuthService.Tests/
├── Dockerfile
└── AuthService.slnx
```

## Known Limitations / Notes

* **Vault TLS validation:** `Program.cs` unconditionally sets `ServerCertificateCustomValidationCallback = ... => true` to accept Vault's self-signed development certificate. Replace with a trusted CA certificate in production.
* **Index creation per request:** `UserRepository` is registered as `Scoped` and calls `_users.Indexes.CreateOne(...)` in its constructor, issuing a synchronous index command on every request scope. Moving index creation to startup (singleton or `IHostedService`) avoids unnecessary overhead.
* **Template leftovers exposed:** `WeatherForecastController.cs` leaves an unauthenticated `GET /WeatherForecast` endpoint active, alongside `WeatherForecast.cs`, `AuthService.http` (targeting `/weatherforecast/`), and empty `Test1.cs`.
* **No token revocation or refresh tokens:** Tokens expire after 60 minutes. While `GET /api/auth/me` returns `401` if a user is deleted from MongoDB, downstream services validate JWTs statelessly until expiry.
* **No login rate limiting:** `POST /api/auth/login` has no built-in throttling or lockout against brute-force attempts.
* **Error response `Detail` omitted:** `AuthController.CreateError` populates `title`, `type`, `status`, and `code`, leaving `detail` unset.
* **Broad `503` mapping on `MemberService` errors:** `MemberServiceClient` calls `EnsureSuccessStatusCode()`, so any non-`404` failure (including `401`/`403`) is caught as `HttpRequestException` and surfaced as `503 MEMBER_SERVICE_UNAVAILABLE`.
* **Config naming inconsistency:** Uses `MongoDB:ConnectionString` (`MongoDB__ConnectionString`) with hardcoded `AuthDb`, whereas sibling services use `MONGODB_CONNECTION_STRING` / `MONGODB_DATABASE` (or Vault `secret/mongodb`).
