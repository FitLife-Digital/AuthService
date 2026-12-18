using AuthService.Domain;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace AuthService.Tests.Unit.Domain;

[TestClass]
public class UserTests
{
    [TestMethod]
    public void CreateAdmin_ShouldSucceed()
    {
        var user = new User(
            "6750c0f1a2b3c4d5e6f70811",
            "admin@example.com",
            "testHash",
            Role.Admin,
            null);

        Assert.AreEqual(Role.Admin, user.Role);
        Assert.IsNull(user.MemberId);
    }

    [TestMethod]
    public void CreateMember_ShouldHaveMemberId()
    {
        var user = new User(
            "6750c0f1a2b3c4d5e6f70811",
            "member@example.com",
            "testHash",
            Role.Member,
            "6750c0f1a2b3c4d5e6f70822");

        Assert.AreEqual(Role.Member, user.Role);
        Assert.IsNotNull(user.MemberId);
    }

    [TestMethod]
    public void CreateMember_WithoutMemberId_ShouldFail()
    {
        Assert.ThrowsExactly<ArgumentException>(() =>
            new User(
                "6750c0f1a2b3c4d5e6f70811",
                "member@example.com",
                "testHash",
                Role.Member,
                null));
    }

    [TestMethod]
    public void CreateUser_WithInvalidEmail_ShouldFail()
    {
        Assert.ThrowsExactly<ArgumentException>(() =>
            new User(
                "6750c0f1a2b3c4d5e6f70811",
                "invalid-email",
                "testHash",
                Role.Admin,
                null));
    }
}