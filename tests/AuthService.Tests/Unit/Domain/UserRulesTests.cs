using AuthService.Domain;

namespace AuthService.Tests.Unit.Domain;

// Unit tests for the invariants the User constructor enforces.
[TestClass]
public class UserRulesTests
{
    private const string Id = "65a000000000000000000001";
    private const string MemberId = "507f1f77bcf86cd799439011";

    [TestMethod]
    public void Trainer_WithMemberId_ShouldDropMemberId()
    {
        var user = new User(Id, "t@fitlife.dk", "hash", Role.Trainer, MemberId);

        Assert.IsNull(user.MemberId);
    }

    [TestMethod]
    public void Admin_WithMemberId_ShouldDropMemberId()
    {
        var user = new User(Id, "a@fitlife.dk", "hash", Role.Admin, MemberId);

        Assert.IsNull(user.MemberId);
    }

    [TestMethod]
    public void Member_WithNonObjectIdMemberId_ShouldFail()
    {
        Assert.ThrowsExactly<ArgumentException>(() => new User(Id, "m@fitlife.dk", "hash", Role.Member, "member-1"));
    }

    [TestMethod]
    [DataRow("")]
    [DataRow("   ")]
    public void BlankPasswordHash_ShouldFail(string hash)
    {
        Assert.ThrowsExactly<ArgumentException>(() => new User(Id, "a@fitlife.dk", hash, Role.Admin, null));
    }

    [TestMethod]
    public void UndefinedRole_ShouldFail()
    {
        Assert.ThrowsExactly<ArgumentException>(() => new User(Id, "a@fitlife.dk", "hash", (Role)42, null));
    }

    [TestMethod]
    public void NewUser_ShouldStoreValuesAndCreatedAt()
    {
        var before = DateTime.UtcNow.AddSeconds(-1);

        var user = new User(Id, "m@fitlife.dk", "hash", Role.Member, MemberId);

        Assert.AreEqual(Id, user.Id);
        Assert.AreEqual("m@fitlife.dk", user.Email);
        Assert.AreEqual("hash", user.PasswordHash);
        Assert.AreEqual(Role.Member, user.Role);
        Assert.AreEqual(MemberId, user.MemberId);
        Assert.IsTrue(user.CreatedAt >= before);
    }
}
