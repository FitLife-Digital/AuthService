using AuthService.Controllers;
using Microsoft.AspNetCore.Authorization;
using System.Reflection;

namespace AuthService.Tests.Security;

// Security tests: only login and health are public; user administration
// is Admin-only; /me needs any valid token.
[TestClass]
public class RoleAuthorizationTests
{
    private static MethodInfo Action(Type controller, string name) => controller.GetMethod(name)!;

    [TestMethod]
    [DataRow(nameof(AuthController.GetAllUsers))]
    [DataRow(nameof(AuthController.CreateUser))]
    [DataRow(nameof(AuthController.DeleteUser))]
    public void UserAdministration_ShouldRequireAdmin(string action)
    {
        Assert.AreEqual("Admin", Action(typeof(AuthController), action).GetCustomAttribute<AuthorizeAttribute>()?.Roles);
    }

    [TestMethod]
    public void Login_ShouldAllowAnonymous()
    {
        Assert.IsNotNull(Action(typeof(AuthController), nameof(AuthController.Login)).GetCustomAttribute<AllowAnonymousAttribute>());
    }

    [TestMethod]
    public void Health_ShouldAllowAnonymous()
    {
        Assert.IsNotNull(Action(typeof(HealthController), nameof(HealthController.Health)).GetCustomAttribute<AllowAnonymousAttribute>());
    }

    [TestMethod]
    public void Me_ShouldRequireAuthenticationWithoutRole()
    {
        var attribute = Action(typeof(AuthController), nameof(AuthController.Me)).GetCustomAttribute<AuthorizeAttribute>();

        Assert.IsNotNull(attribute);
        Assert.IsNull(attribute.Roles);
    }

    [TestMethod]
    public void OnlyLoginAndHealth_ShouldBePublic()
    {
        var publicActions = new[] { typeof(AuthController), typeof(HealthController) }
            .SelectMany(t => t.GetMethods(BindingFlags.Public | BindingFlags.Instance | BindingFlags.DeclaredOnly))
            .Where(m => m.GetCustomAttribute<AllowAnonymousAttribute>() != null)
            .Select(m => m.Name).OrderBy(n => n);

        CollectionAssert.AreEqual(new[] { "Health", "Login" }, publicActions.ToArray());
    }
}
