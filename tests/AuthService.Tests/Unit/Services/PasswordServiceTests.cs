using AuthService.Services;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace AuthService.Tests.Unit.Services;

[TestClass]
public class PasswordServiceTests
{
    [TestMethod]
    public void HashPassword_ShouldNotReturnPlainText()
    {
        var service = new PasswordService();
        string password = "TestPassword123!";

        string hash = service.HashPassword(password);

        Assert.AreNotEqual(password, hash);
    }

    [TestMethod]
    public void CorrectPassword_ShouldBeVerified()
    {
        var service = new PasswordService();
        string hash = service.HashPassword("TestPassword123!");

        Assert.IsTrue(
            service.VerifyPassword("TestPassword123!", hash));
    }

    [TestMethod]
    public void WrongPassword_ShouldBeRejected()
    {
        var service = new PasswordService();
        string hash = service.HashPassword("TestPassword123!");

        Assert.IsFalse(
            service.VerifyPassword("WrongPassword", hash));
    }
}