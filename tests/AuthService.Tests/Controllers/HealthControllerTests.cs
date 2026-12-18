using AuthService.Controllers;
using Microsoft.AspNetCore.Mvc;
using MongoDB.Bson;
using MongoDB.Driver;
using Moq;
using VaultSharp;
using VaultSharp.V1.Commons;

namespace AuthService.Tests.Controllers;

// Controller tests for /health: 200 only when MongoDB and Vault both answer.
[TestClass]
public class HealthControllerTests
{
    private Mock<IMongoDatabase> _database = null!;
    private Mock<IVaultClient> _vault = null!;

    [TestInitialize]
    public void Setup()
    {
        _database = new Mock<IMongoDatabase>();
        _vault = new Mock<IVaultClient> { DefaultValue = DefaultValue.Mock };
        _database.Setup(d => d.RunCommandAsync(It.IsAny<Command<BsonDocument>>(), It.IsAny<ReadPreference>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(new BsonDocument("ok", 1));
        _vault.Setup(v => v.V1.Secrets.KeyValue.V2.ReadSecretAsync(It.IsAny<string>(), It.IsAny<int?>(), It.IsAny<string>(), It.IsAny<string>()))
            .ReturnsAsync(new Secret<SecretData>());
    }

    private async Task<ObjectResult> Run() =>
        (ObjectResult)await new HealthController(_database.Object, _vault.Object).Health(CancellationToken.None);

    private static string? Status(ObjectResult r) => r.Value!.GetType().GetProperty("status")!.GetValue(r.Value)?.ToString();

    [TestMethod]
    public async Task Health_AllDependenciesUp_ShouldReturnHealthy()
    {
        var result = await Run();

        Assert.AreEqual(200, result.StatusCode);
        Assert.AreEqual("Healthy", Status(result));
    }

    [TestMethod]
    public async Task Health_MongoDown_ShouldReturn503()
    {
        _database.Setup(d => d.RunCommandAsync(It.IsAny<Command<BsonDocument>>(), It.IsAny<ReadPreference>(), It.IsAny<CancellationToken>()))
            .ThrowsAsync(new TimeoutException());

        var result = await Run();

        Assert.AreEqual(503, result.StatusCode);
        Assert.AreEqual("Unhealthy", Status(result));
    }

    [TestMethod]
    public async Task Health_VaultDown_ShouldReturn503()
    {
        _vault.Setup(v => v.V1.Secrets.KeyValue.V2.ReadSecretAsync(It.IsAny<string>(), It.IsAny<int?>(), It.IsAny<string>(), It.IsAny<string>()))
            .ThrowsAsync(new HttpRequestException());

        var result = await Run();

        Assert.AreEqual(503, result.StatusCode);
    }

    [TestMethod]
    public async Task Health_ShouldReadJwtSecretFromSecretMount()
    {
        await Run();

        _vault.Verify(v => v.V1.Secrets.KeyValue.V2.ReadSecretAsync("jwt", It.IsAny<int?>(), "secret", It.IsAny<string>()), Times.Once);
    }
}
