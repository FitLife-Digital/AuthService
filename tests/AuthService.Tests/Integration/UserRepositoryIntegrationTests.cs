using AuthService.Domain;
using AuthService.Repositories;
using MongoDB.Driver;
using Testcontainers.MongoDb;

namespace AuthService.Tests.Integration;

// Integration tests: UserRepository against a real MongoDB in Docker
// (Testcontainers). Marked Inconclusive when Docker is unavailable.
[TestClass]
[TestCategory("Integration")]
public class UserRepositoryIntegrationTests
{
    private const string MemberId = "507f1f77bcf86cd799439011";
    private static MongoDbContainer? _container;
    private static string? _skipReason;
    private UserRepository _repository = null!;

    [ClassInitialize]
    public static async Task StartMongo(TestContext _)
    {
        try
        {
            _container = new MongoDbBuilder("mongo:7").Build();
            await _container.StartAsync();
        }
        catch (Exception ex)
        {
            _skipReason = "Docker is not available: " + ex.Message;
        }
    }

    [ClassCleanup]
    public static async Task StopMongo()
    {
        if (_container != null) await _container.DisposeAsync();
    }

    [TestInitialize]
    public void Setup()
    {
        if (_skipReason != null) Assert.Inconclusive(_skipReason);
        var database = new MongoClient(_container!.GetConnectionString()).GetDatabase("AuthDb_" + Guid.NewGuid().ToString("N"));
        _repository = new UserRepository(database);
    }

    private static User Member(string id, string email, string memberId = MemberId) => new(id, email, "hash", Role.Member, memberId);

    [TestMethod]
    public async Task Create_ThenGetById_ShouldRoundTripAllFields()
    {
        var user = Member("65a000000000000000000001", "m@fitlife.dk");

        await _repository.CreateAsync(user);
        var loaded = await _repository.GetByIdAsync(user.Id);

        Assert.IsNotNull(loaded);
        Assert.AreEqual("m@fitlife.dk", loaded.Email);
        Assert.AreEqual("hash", loaded.PasswordHash);
        Assert.AreEqual(Role.Member, loaded.Role);
        Assert.AreEqual(MemberId, loaded.MemberId);
    }

    [TestMethod]
    public async Task GetByEmail_ShouldIgnoreCase()
    {
        await _repository.CreateAsync(Member("65a000000000000000000001", "m@fitlife.dk"));

        Assert.IsNotNull(await _repository.GetByEmailAsync("M@FitLife.DK"));
    }

    [TestMethod]
    public async Task Create_DuplicateEmailDifferentCase_ShouldBeRejectedByIndex()
    {
        await _repository.CreateAsync(Member("65a000000000000000000001", "m@fitlife.dk"));

        var ex = await Assert.ThrowsExactlyAsync<MongoWriteException>(() =>
            _repository.CreateAsync(Member("65a000000000000000000002", "M@fitlife.dk")));

        Assert.AreEqual(ServerErrorCategory.DuplicateKey, ex.WriteError.Category);
    }

    [TestMethod]
    public async Task GetAll_ShouldReturnEveryUser()
    {
        await _repository.CreateAsync(Member("65a000000000000000000001", "a@fitlife.dk"));
        await _repository.CreateAsync(new User("65a000000000000000000002", "t@fitlife.dk", "hash", Role.Trainer, null));

        Assert.HasCount(2, (await _repository.GetAllAsync()));
    }

    [TestMethod]
    public async Task Delete_Existing_ShouldReturnTrue_Unknown_ShouldReturnFalse()
    {
        await _repository.CreateAsync(Member("65a000000000000000000001", "a@fitlife.dk"));

        Assert.IsTrue(await _repository.DeleteAsync("65a000000000000000000001"));
        Assert.IsFalse(await _repository.DeleteAsync("65a000000000000000000001"));
    }

    [TestMethod]
    public async Task DeleteByMemberId_ShouldRemoveOnlyThatMembersLogins()
    {
        await _repository.CreateAsync(Member("65a000000000000000000001", "a@fitlife.dk"));
        await _repository.CreateAsync(Member("65a000000000000000000002", "b@fitlife.dk", "507f1f77bcf86cd799439012"));

        var removed = await _repository.DeleteByMemberIdAsync(MemberId);

        Assert.AreEqual(1L, removed);
        Assert.HasCount(1, (await _repository.GetAllAsync()));
    }

    [TestMethod]
    public async Task DeleteByMemberId_Unknown_ShouldReturnZero()
    {
        Assert.AreEqual(0L, await _repository.DeleteByMemberIdAsync("507f1f77bcf86cd799439099"));
    }
}
