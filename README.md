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

# Run all tests (see the Tests section for categories)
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

The test project `tests/AuthService.Tests` uses **MSTest 4.0.2**, **Moq 4.21.0** and **Testcontainers.MongoDb** (for the integration tests). Each test category has its own folder, and each folder has its own namespace (for example `AuthService.Tests.Controllers`).

### Running the tests

```bash
# All tests (the integration tests start a MongoDB container, so Docker must be running)
dotnet test

# Everything except the integration tests (no Docker needed)
dotnet test --filter "TestCategory!=Integration"

# Only the integration tests
dotnet test --filter "TestCategory=Integration"

# One category, selected by its folder namespace
dotnet test --filter "FullyQualifiedName~AuthService.Tests.Controllers"
```

If Docker is not available, the integration tests are reported as *Inconclusive* instead of failing, so the rest of the suite still runs in any environment.

### Test categories

* **Unit / Domain:** the `User` invariants (email, password hash, role, `memberId` only for members).
* **Unit / Services:** `JwtService` (claims, lifetime, HS256 signature, issuer and audience validation) and `PasswordService` (BCrypt).
* **Controllers:** `AuthController` and `HealthController`. The repository, Vault and MongoDB are mocked with Moq, and MemberService is replaced by a stub `HttpMessageHandler`. They check status codes and the error codes in the `ProblemDetails` responses.
* **Clients:** `MemberServiceClient`, the synchronous call to MemberService: status mapping, URL and Bearer token forwarding.
* **Security:** checks that only `login` and `health` are public, user administration is Admin-only, and `/me` requires a token.
* **Validation:** the DataAnnotations on the DTOs and the strict JSON contract (`JsonUnmappedMemberHandling.Disallow`).
* **Messaging:** the `member.deleted` consumer and handler: ack and nack, retry, idempotency and invalid JSON.
* **Integration:** `UserRepository` against a real MongoDB 7 container. Covers the unique email index (case-insensitive), `DeleteByMemberIdAsync` and the BSON round-trip of `User`.

| Category | Folder | Test cases |
|---|---|---|
| Unit tests – domain model | `tests/.../Unit/Domain/` | 11 |
| Unit tests – services | `tests/.../Unit/Services/` | 20 |
| Controller tests | `tests/.../Controllers/` | 36 |
| HTTP client tests | `tests/.../Clients/` | 7 |
| Security / authorization tests | `tests/.../Security/` | 7 |
| Validation and contract tests (DTOs) | `tests/.../Validation/` | 11 |
| Messaging tests (RabbitMQ) | `tests/.../Messaging/` | 8 |
| Integration tests (MongoDB via Testcontainers) | `tests/.../Integration/` | 7 |
| **Total** | | **107** |

### Unit tests – domain model (11)

**`Unit/Domain/UserRulesTests.cs`** – UserRulesTests. Unit tests for the invariants the User constructor enforces.

| Test | Cases |
|---|---|
| `Trainer_WithMemberId_ShouldDropMemberId` | 1 |
| `Admin_WithMemberId_ShouldDropMemberId` | 1 |
| `Member_WithNonObjectIdMemberId_ShouldFail` | 1 |
| `BlankPasswordHash_ShouldFail` | 2 |
| `UndefinedRole_ShouldFail` | 1 |
| `NewUser_ShouldStoreValuesAndCreatedAt` | 1 |

**`Unit/Domain/UserTests.cs`** – UserTests

| Test | Cases |
|---|---|
| `CreateAdmin_ShouldSucceed` | 1 |
| `CreateMember_ShouldHaveMemberId` | 1 |
| `CreateMember_WithoutMemberId_ShouldFail` | 1 |
| `CreateUser_WithInvalidEmail_ShouldFail` | 1 |

### Unit tests – services (20)

**`Unit/Services/JwtServiceEdgeCaseTests.cs`** – JwtServiceEdgeCaseTests. Unit tests for the claims and signature checks other services depend on.

| Test | Cases |
|---|---|
| `Token_ShouldContainSubjectAndEmail` | 1 |
| `Token_ShouldUseHs256` | 1 |
| `Token_ShouldNotContainPasswordHash` | 1 |
| `Token_SignedWithOtherSecret_ShouldFailValidation` | 1 |
| `Token_WithWrongIssuer_ShouldFailValidation` | 1 |
| `Trainer_ShouldGetTrainerRoleAndNoMemberId` | 1 |

**`Unit/Services/JwtServiceTests.cs`** – JwtServiceTests

| Test | Cases |
|---|---|
| `GenerateToken_ShouldReturnToken` | 1 |
| `GenerateToken_ShouldContainCorrectRole` | 1 |
| `GenerateToken_MemberShouldContainMemberId` | 1 |
| `GenerateToken_AdminShouldNotContainMemberId` | 1 |
| `GenerateToken_ShouldContainIssuerAndAudience` | 1 |
| `GenerateToken_ShouldExpireAfter60Minutes` | 1 |
| `GenerateToken_ShouldHaveValidSignature` | 1 |

**`Unit/Services/PasswordServiceEdgeCaseTests.cs`** – PasswordServiceEdgeCaseTests. Unit tests for BCrypt hashing behaviour that the login flow relies on.

| Test | Cases |
|---|---|
| `SamePassword_ShouldProduceDifferentHashes` | 1 |
| `Hash_ShouldBeBCryptFormat` | 1 |
| `Verify_ShouldBeCaseSensitive` | 1 |
| `Verify_UnicodePassword_ShouldWork` | 1 |

**`Unit/Services/PasswordServiceTests.cs`** – PasswordServiceTests

| Test | Cases |
|---|---|
| `HashPassword_ShouldNotReturnPlainText` | 1 |
| `CorrectPassword_ShouldBeVerified` | 1 |
| `WrongPassword_ShouldBeRejected` | 1 |

### Controller tests (36)

**`Controllers/AuthControllerEdgeCaseTests.cs`** – AuthControllerEdgeCaseTests. Controller tests for validation branches, error codes and the member-verification paths not covered in AuthControllerTests.

| Test | Cases |
|---|---|
| `Login_PasswordOver72Bytes_ShouldReturnValidationError` | 1 |
| `Login_Success_ShouldReturnBearerTokenFor3600Seconds` | 1 |
| `Login_UnknownEmailAndWrongPassword_ShouldGiveSameErrorCode` | 1 |
| `CreateUser_UndefinedRole_ShouldReturnValidationError` | 1 |
| `CreateUser_MissingRole_ShouldReturnValidationError` | 1 |
| `CreateUser_PasswordOver72Bytes_ShouldReturnValidationError` | 1 |
| `CreateUser_MalformedMemberId_ShouldReturnValidationError` | 1 |
| `CreateUser_DuplicateEmail_ShouldReturnEmailTaken` | 1 |
| `CreateMember_WithoutBearerHeader_ShouldReturnUnauthorized` | 1 |
| `CreateMember_WithNonBearerScheme_ShouldReturnUnauthorized` | 1 |
| `CreateMember_MemberServiceTimeout_ShouldReturn503` | 1 |
| `CreateMember_UnknownMember_ShouldReturnMemberNotFound` | 1 |
| `CreateTrainer_ShouldNotCallMemberService` | 1 |
| `CreateUser_ShouldStoreHashedPassword` | 1 |
| `CreateUser_ResponseShouldPointToNewUser` | 1 |
| `Me_WithoutSubject_ShouldReturnUnauthorized` | 1 |
| `Me_DeletedUser_ShouldReturnUnauthorized` | 1 |
| `DeleteUser_OwnAccount_ShouldNotTouchRepository` | 1 |

**`Controllers/AuthControllerTests.cs`** – AuthControllerTests

| Test | Cases |
|---|---|
| `Login_WithCorrectPassword_ShouldReturnOk` | 1 |
| `Login_WithWrongPassword_ShouldReturnUnauthorized` | 1 |
| `Login_WithUnknownEmail_ShouldReturnUnauthorized` | 1 |
| `CreateUser_WithDuplicateEmail_ShouldReturnConflict` | 1 |
| `CreateUser_WithValidData_ShouldReturnCreated` | 1 |
| `CreateMember_WithoutMemberId_ShouldReturnBadRequest` | 1 |
| `Me_WithValidUser_ShouldReturnOk` | 1 |
| `CreateMember_WithExistingMemberId_ShouldReturnCreated` | 1 |
| `CreateMember_WithUnknownMemberId_ShouldReturnBadRequest` | 1 |
| `CreateMember_WhenMemberServiceUnavailable_ShouldReturn503` | 1 |
| `GetAllUsers_ShouldReturnSortedUserResponses` | 1 |
| `DeleteUser_WithExistingOtherUser_ShouldReturnNoContent` | 1 |
| `DeleteUser_WithUnknownUser_ShouldReturnNotFound` | 1 |
| `DeleteUser_OwnAccount_ShouldReturnBadRequest` | 1 |

**`Controllers/HealthControllerTests.cs`** – HealthControllerTests. Controller tests for /health: 200 only when MongoDB and Vault both answer.

| Test | Cases |
|---|---|
| `Health_AllDependenciesUp_ShouldReturnHealthy` | 1 |
| `Health_MongoDown_ShouldReturn503` | 1 |
| `Health_VaultDown_ShouldReturn503` | 1 |
| `Health_ShouldReadJwtSecretFromSecretMount` | 1 |

### HTTP client tests (7)

**`Clients/MemberServiceClientTests.cs`** – MemberServiceClientTests. HTTP client tests: MemberServiceClient against a stub message handler, covering the synchronous AuthService -> MemberService call.

| Test | Cases |
|---|---|
| `MemberExists_Ok_ShouldReturnTrue` | 1 |
| `MemberExists_NotFound_ShouldReturnFalse` | 1 |
| `MemberExists_ErrorStatus_ShouldThrow` | 3 |
| `MemberExists_ShouldCallMemberEndpointWithGet` | 1 |
| `MemberExists_ShouldForwardAdminTokenAsBearer` | 1 |

### Security / authorization tests (7)

**`Security/RoleAuthorizationTests.cs`** – RoleAuthorizationTests. Security tests: only login and health are public; user administration is Admin-only; /me needs any valid token.

| Test | Cases |
|---|---|
| `UserAdministration_ShouldRequireAdmin` | 3 |
| `Login_ShouldAllowAnonymous` | 1 |
| `Health_ShouldAllowAnonymous` | 1 |
| `Me_ShouldRequireAuthenticationWithoutRole` | 1 |
| `OnlyLoginAndHealth_ShouldBePublic` | 1 |

### Validation and contract tests (DTOs) (11)

**`Validation/RequestValidationTests.cs`** – RequestValidationTests. Validation tests: DataAnnotations on the request DTOs (applied by [ApiController] before the action runs) and the strict JSON contract.

| Test | Cases |
|---|---|
| `Login_Valid_ShouldPass` | 1 |
| `Login_InvalidEmail_ShouldFail` | 1 |
| `Login_PasswordShorterThan8_ShouldFail` | 1 |
| `CreateUser_MissingRole_ShouldFail` | 1 |
| `CreateUser_MemberIdNotLowercaseObjectId_ShouldFail` | 3 |
| `CreateUser_ValidMember_ShouldPass` | 1 |
| `LoginJson_WithUnknownProperty_ShouldBeRejected` | 1 |
| `CreateUserJson_WithUnknownProperty_ShouldBeRejected` | 1 |
| `UserResponse_ShouldNotExposePasswordHash` | 1 |

### Messaging tests (RabbitMQ) (8)

**`Messaging/MemberDeletedTests.cs`** – MemberDeletedTests. Messaging tests for the member.deleted consumer: a deleted member must not be able to log in (acceptance test T10). Messages use MemberService's format.

| Test | Cases |
|---|---|
| `ValidMessage_DeletesLoginAndAcks` | 1 |
| `SameEventTwice_SecondTimeFindsNothing_StillAcks` | 1 |
| `InvalidMessage_IsRejected_AndNothingIsDeleted` | 3 |
| `NotJson_IsRejected` | 1 |
| `DatabaseDown_IsRetried` | 1 |
| `Handler_DeletesLoginsForTheMember` | 1 |

### Integration tests (MongoDB via Testcontainers) (7)

**`Integration/UserRepositoryIntegrationTests.cs`** – UserRepositoryIntegrationTests. Integration tests: UserRepository against a real MongoDB in Docker (Testcontainers). Marked Inconclusive when Docker is unavailable.

| Test | Cases |
|---|---|
| `Create_ThenGetById_ShouldRoundTripAllFields` | 1 |
| `GetByEmail_ShouldIgnoreCase` | 1 |
| `Create_DuplicateEmailDifferentCase_ShouldBeRejectedByIndex` | 1 |
| `GetAll_ShouldReturnEveryUser` | 1 |
| `Delete_Existing_ShouldReturnTrue_Unknown_ShouldReturnFalse` | 1 |
| `DeleteByMemberId_ShouldRemoveOnlyThatMembersLogins` | 1 |
| `DeleteByMemberId_Unknown_ShouldReturnZero` | 1 |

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
│   ├── Controllers/         # AuthController, HealthController
│   ├── Domain/              # Role, User
│   ├── Dtos/                # LoginRequest, CreateUserRequest, TokenResponse, UserResponse
│   ├── Repositories/        # IUserRepository, UserRepository (MongoDB)
│   ├── Services/            # AdminSeeder, JwtService, PasswordService
│   ├── NLog.config
│   └── Program.cs
├── tests/AuthService.Tests/
│   ├── Unit/Domain/         # User rules
│   ├── Unit/Services/       # JwtService, PasswordService
│   ├── Controllers/         # AuthController, HealthController
│   ├── Clients/             # MemberServiceClient
│   ├── Security/            # [Authorize] / [AllowAnonymous] policy
│   ├── Validation/          # DTO validation, JSON contract
│   ├── Messaging/           # member.deleted consumer
│   └── Integration/         # UserRepository + MongoDB (Testcontainers)
├── Dockerfile
└── AuthService.slnx
```

## Known Limitations / Notes

* **Vault TLS validation:** `Program.cs` unconditionally sets `ServerCertificateCustomValidationCallback = ... => true` to accept Vault's self-signed development certificate. Replace with a trusted CA certificate in production.
* **Index creation per request:** `UserRepository` is registered as `Scoped` and calls `_users.Indexes.CreateOne(...)` in its constructor, issuing a synchronous index command on every request scope. Moving index creation to startup (singleton or `IHostedService`) avoids unnecessary overhead.
* **No token revocation or refresh tokens:** Tokens expire after 60 minutes. While `GET /api/auth/me` returns `401` if a user is deleted from MongoDB, downstream services validate JWTs statelessly until expiry.
* **No login rate limiting:** `POST /api/auth/login` has no built-in throttling or lockout against brute-force attempts.
* **Error response `Detail` omitted:** `AuthController.CreateError` populates `title`, `type`, `status`, and `code`, leaving `detail` unset.
* **Broad `503` mapping on `MemberService` errors:** `MemberServiceClient` calls `EnsureSuccessStatusCode()`, so any non-`404` failure (including `401`/`403`) is caught as `HttpRequestException` and surfaced as `503 MEMBER_SERVICE_UNAVAILABLE`.
* **Config naming inconsistency:** Uses `MongoDB:ConnectionString` (`MongoDB__ConnectionString`) with hardcoded `AuthDb`, whereas sibling services use `MONGODB_CONNECTION_STRING` / `MONGODB_DATABASE` (or Vault `secret/mongodb`).
