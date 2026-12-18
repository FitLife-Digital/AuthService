using AuthService.Clients;
using AuthService.Controllers;
using AuthService.Domain;
using AuthService.Dtos;
using AuthService.Repositories;
using AuthService.Services;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Logging.Abstractions;
using Moq;
using System.Net;
using System.Security.Claims;

namespace AuthService.Tests.Controllers;

// Controller tests for validation branches, error codes and the
// member-verification paths not covered in AuthControllerTests.
[TestClass]
public class AuthControllerEdgeCaseTests
{
    private const string MemberId = "507f1f77bcf86cd799439011";
    private Mock<IUserRepository> _repository = null!;
    private Func<HttpRequestMessage, Task<HttpResponseMessage>> _memberService = null!;
    private int _memberServiceCalls;
    private PasswordService _passwords = null!;
    private AuthController _controller = null!;

    private sealed class DelegateHandler(Func<HttpRequestMessage, Task<HttpResponseMessage>> send) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct) => send(request);
    }

    [TestInitialize]
    public void Setup()
    {
        _repository = new Mock<IUserRepository>();
        _passwords = new PasswordService();
        _memberServiceCalls = 0;
        _memberService = _ => Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK));
        var http = new HttpClient(new DelegateHandler(r => { _memberServiceCalls++; return _memberService(r); }))
        {
            BaseAddress = new Uri("http://memberservice/")
        };

        _controller = new AuthController(_repository.Object, _passwords,
            new JwtService("fitlife-auth", "FitLife-Test-Secret-Key-For-Unit-Testing-Only"),
            new MemberServiceClient(http), NullLogger<AuthController>.Instance);
        SetUser("admin-id", "Bearer admin-jwt");
    }

    private void SetUser(string? userId, string? authorization = null)
    {
        var claims = new List<Claim> { new(ClaimTypes.Role, "Admin") };
        if (userId != null) claims.Add(new Claim("sub", userId));
        var context = new DefaultHttpContext { User = new ClaimsPrincipal(new ClaimsIdentity(claims, "Test")) };
        if (authorization != null) context.Request.Headers.Authorization = authorization;
        _controller.ControllerContext = new ControllerContext { HttpContext = context };
    }

    private static string? Code(IActionResult result) =>
        ((result as ObjectResult)?.Value as ProblemDetails)?.Extensions["code"]?.ToString();

    private static CreateUserRequest MemberRequest() =>
        new() { Email = "m@fitlife.dk", Password = "Password123!", Role = Role.Member, MemberId = MemberId };

    // ----- Login -----

    [TestMethod]
    public async Task Login_PasswordOver72Bytes_ShouldReturnValidationError()
    {
        var result = await _controller.Login(new LoginRequest { Email = "a@fitlife.dk", Password = new string('x', 73) });

        Assert.IsInstanceOfType<BadRequestObjectResult>(result);
        Assert.AreEqual("VALIDATION_ERROR", Code(result));
        _repository.Verify(r => r.GetByEmailAsync(It.IsAny<string>()), Times.Never);
    }

    [TestMethod]
    public async Task Login_Success_ShouldReturnBearerTokenFor3600Seconds()
    {
        var user = new User("65a000000000000000000001", "a@fitlife.dk", _passwords.HashPassword("Password123!"), Role.Admin, null);
        _repository.Setup(r => r.GetByEmailAsync("a@fitlife.dk")).ReturnsAsync(user);

        var result = await _controller.Login(new LoginRequest { Email = "a@fitlife.dk", Password = "Password123!" }) as OkObjectResult;
        var token = result?.Value as TokenResponse;

        Assert.IsNotNull(token);
        Assert.AreEqual("Bearer", token.TokenType);
        Assert.AreEqual(3600, token.ExpiresIn);
        Assert.HasCount(3, token.AccessToken.Split('.'));
    }

    [TestMethod]
    public async Task Login_UnknownEmailAndWrongPassword_ShouldGiveSameErrorCode()
    {
        var user = new User("65a000000000000000000001", "a@fitlife.dk", _passwords.HashPassword("Password123!"), Role.Admin, null);
        _repository.Setup(r => r.GetByEmailAsync("a@fitlife.dk")).ReturnsAsync(user);

        var unknown = await _controller.Login(new LoginRequest { Email = "x@fitlife.dk", Password = "Password123!" });
        var wrong = await _controller.Login(new LoginRequest { Email = "a@fitlife.dk", Password = "Wrong123!!" });

        Assert.AreEqual("INVALID_CREDENTIALS", Code(unknown));
        Assert.AreEqual(Code(unknown), Code(wrong));
    }

    // ----- CreateUser validation -----

    [TestMethod]
    public async Task CreateUser_UndefinedRole_ShouldReturnValidationError()
    {
        var result = await _controller.CreateUser(new CreateUserRequest { Email = "a@fitlife.dk", Password = "Password123!", Role = (Role)9 });

        Assert.AreEqual("VALIDATION_ERROR", Code(result));
    }

    [TestMethod]
    public async Task CreateUser_MissingRole_ShouldReturnValidationError()
    {
        var result = await _controller.CreateUser(new CreateUserRequest { Email = "a@fitlife.dk", Password = "Password123!", Role = null });

        Assert.AreEqual("VALIDATION_ERROR", Code(result));
    }

    [TestMethod]
    public async Task CreateUser_PasswordOver72Bytes_ShouldReturnValidationError()
    {
        var result = await _controller.CreateUser(new CreateUserRequest { Email = "a@fitlife.dk", Password = new string('x', 73), Role = Role.Admin });

        Assert.AreEqual("VALIDATION_ERROR", Code(result));
    }

    [TestMethod]
    public async Task CreateUser_MalformedMemberId_ShouldReturnValidationError()
    {
        var request = MemberRequest();
        request.MemberId = "not-an-object-id";

        var result = await _controller.CreateUser(request);

        Assert.AreEqual("VALIDATION_ERROR", Code(result));
        Assert.AreEqual(0, _memberServiceCalls);
    }

    [TestMethod]
    public async Task CreateUser_DuplicateEmail_ShouldReturnEmailTaken()
    {
        _repository.Setup(r => r.GetByEmailAsync("m@fitlife.dk"))
            .ReturnsAsync(new User("65a000000000000000000001", "m@fitlife.dk", "hash", Role.Admin, null));

        var result = await _controller.CreateUser(MemberRequest());

        Assert.AreEqual(409, (result as ObjectResult)?.StatusCode);
        Assert.AreEqual("EMAIL_TAKEN", Code(result));
    }

    // ----- CreateUser member verification -----

    [TestMethod]
    public async Task CreateMember_WithoutBearerHeader_ShouldReturnUnauthorized()
    {
        SetUser("admin-id");

        var result = await _controller.CreateUser(MemberRequest());

        Assert.IsInstanceOfType<UnauthorizedObjectResult>(result);
        Assert.AreEqual(0, _memberServiceCalls);
    }

    [TestMethod]
    public async Task CreateMember_WithNonBearerScheme_ShouldReturnUnauthorized()
    {
        SetUser("admin-id", "Basic abc");

        var result = await _controller.CreateUser(MemberRequest());

        Assert.IsInstanceOfType<UnauthorizedObjectResult>(result);
    }

    [TestMethod]
    public async Task CreateMember_MemberServiceTimeout_ShouldReturn503()
    {
        _memberService = _ => throw new TaskCanceledException();

        var result = await _controller.CreateUser(MemberRequest());

        Assert.AreEqual(503, (result as ObjectResult)?.StatusCode);
        Assert.AreEqual("MEMBER_SERVICE_UNAVAILABLE", Code(result));
        _repository.Verify(r => r.CreateAsync(It.IsAny<User>()), Times.Never);
    }

    [TestMethod]
    public async Task CreateMember_UnknownMember_ShouldReturnMemberNotFound()
    {
        _memberService = _ => Task.FromResult(new HttpResponseMessage(HttpStatusCode.NotFound));

        var result = await _controller.CreateUser(MemberRequest());

        Assert.AreEqual("MEMBER_NOT_FOUND", Code(result));
    }

    [TestMethod]
    public async Task CreateTrainer_ShouldNotCallMemberService()
    {
        var result = await _controller.CreateUser(new CreateUserRequest { Email = "t@fitlife.dk", Password = "Password123!", Role = Role.Trainer });

        Assert.IsInstanceOfType<CreatedResult>(result);
        Assert.AreEqual(0, _memberServiceCalls);
    }

    [TestMethod]
    public async Task CreateUser_ShouldStoreHashedPassword()
    {
        User? saved = null;
        _repository.Setup(r => r.CreateAsync(It.IsAny<User>())).Callback<User>(u => saved = u).Returns(Task.CompletedTask);

        await _controller.CreateUser(new CreateUserRequest { Email = "t@fitlife.dk", Password = "Password123!", Role = Role.Trainer });

        Assert.IsNotNull(saved);
        Assert.AreNotEqual("Password123!", saved.PasswordHash);
        Assert.IsTrue(_passwords.VerifyPassword("Password123!", saved.PasswordHash));
    }

    [TestMethod]
    public async Task CreateUser_ResponseShouldPointToNewUser()
    {
        var result = await _controller.CreateUser(new CreateUserRequest { Email = "t@fitlife.dk", Password = "Password123!", Role = Role.Trainer }) as CreatedResult;
        var body = result?.Value as UserResponse;

        Assert.IsNotNull(body);
        Assert.AreEqual($"/api/auth/users/{body.Id}", result!.Location);
        Assert.AreEqual(Role.Trainer, body.Role);
    }

    // ----- Me / Delete -----

    [TestMethod]
    public async Task Me_WithoutSubject_ShouldReturnUnauthorized()
    {
        SetUser(null);

        var result = await _controller.Me();

        Assert.IsInstanceOfType<UnauthorizedObjectResult>(result);
    }

    [TestMethod]
    public async Task Me_DeletedUser_ShouldReturnUnauthorized()
    {
        _repository.Setup(r => r.GetByIdAsync("admin-id")).ReturnsAsync((User?)null);

        var result = await _controller.Me();

        Assert.IsInstanceOfType<UnauthorizedObjectResult>(result);
    }

    [TestMethod]
    public async Task DeleteUser_OwnAccount_ShouldNotTouchRepository()
    {
        var result = await _controller.DeleteUser("admin-id");

        Assert.AreEqual("CANNOT_DELETE_SELF", Code(result));
        _repository.Verify(r => r.DeleteAsync(It.IsAny<string>()), Times.Never);
    }
}
