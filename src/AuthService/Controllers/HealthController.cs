using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using MongoDB.Bson;
using MongoDB.Driver;
using VaultSharp;

namespace AuthService.Controllers;

[ApiController]
[Route("health")]
public class HealthController : ControllerBase
{
    private readonly IMongoDatabase _database;
    private readonly IVaultClient _vaultClient;

    // Dependency injection for MongoDB and Vault
    public HealthController(
        IMongoDatabase database,
        IVaultClient vaultClient)
    {
        _database = database;
        _vaultClient = vaultClient;
    }

    // GET: /health
    // Public endpoint that checks service dependencies
    [AllowAnonymous]
    [HttpGet]
    public async Task<IActionResult> Health(
        CancellationToken cancellationToken)
    {
        try
        {
            // Limit the health check to 5 seconds
            using var timeout = CancellationTokenSource
                .CreateLinkedTokenSource(cancellationToken);

            timeout.CancelAfter(TimeSpan.FromSeconds(5));

            // Check if MongoDB is responding
            await _database.RunCommandAsync<BsonDocument>(
                new BsonDocument("ping", 1),
                cancellationToken: timeout.Token);

            // Check if the JWT secret is accessible in Vault
            await _vaultClient.V1.Secrets.KeyValue.V2
                .ReadSecretAsync(
                    path: "jwt",
                    mountPoint: "secret")
                .WaitAsync(timeout.Token);

            // Return 200 if both dependencies are available
            return Ok(new
            {
                status = "Healthy"
            });
        }
        catch (Exception)
        {
            // Return 503 if a dependency is unavailable
            return StatusCode(503, new
            {
                status = "Unhealthy"
            });
        }
    }
}