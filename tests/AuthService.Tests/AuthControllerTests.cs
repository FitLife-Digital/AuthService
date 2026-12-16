using AuthService.Controllers;
using AuthService.Domain;
using AuthService.Dtos;
using AuthService.Repositories;
using AuthService.Services;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Http;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using MongoDB.Bson;
using Moq;
using Moq.Protected;
using System.Security.Claims;
using System.Net;
using AuthService.Clients;
using Microsoft.Extensions.Logging.Abstractions;

namespace AuthService.Tests;

[TestClass]
public class AuthControllerTests
{
    private Mock<IUserRepository> _repository = null!;
    private Mock<HttpMessageHandler> _httpHandler = null!;
    private PasswordService _passwordService = null!;
    private AuthController _controller = null!;

    // Prepare the controller before each test
    [TestInitialize]
    public void Setup()
    {
        _repository = new Mock<IUserRepository>();
        _passwordService = new PasswordService();

        // Simulate HTTP communication with MemberService
        _httpHandler = new Mock<HttpMessageHandler>(
            MockBehavior.Strict);

        var httpClient = new HttpClient(_httpHandler.Object)
        {
            BaseAddress = new Uri("http://localhost:5004/")
        };

        var memberServiceClient =
            new MemberServiceClient(httpClient);

        // JWT service with test credentials
        var jwtService = new JwtService(
            "fitlife-auth",
            "FitLife-Test-Secret-Key-For-Unit-Testing-Only"
        );

        // Create the controller with a test logger
        _controller = new AuthController(
            _repository.Object,
            _passwordService,
            jwtService,
            memberServiceClient,
            NullLogger<AuthController>.Instance
        );

        // Simulate an HTTP request with an Admin token
        _controller.ControllerContext = new ControllerContext
        {
            HttpContext = new DefaultHttpContext()
        };

        _controller.Request.Headers.Authorization =
            "Bearer test-admin-token";
    }

    // Simulate a response from MemberService
    private void SetupMemberServiceResponse(
        HttpStatusCode statusCode)
    {
        _httpHandler.Protected()
            .Setup<Task<HttpResponseMessage>>(
                "SendAsync",
                ItExpr.IsAny<HttpRequestMessage>(),
                ItExpr.IsAny<CancellationToken>())
            .ReturnsAsync(new HttpResponseMessage(statusCode));
    }

    // Test 1: Correct login returns 200 OK
    [TestMethod]
    public async Task Login_WithCorrectPassword_ShouldReturnOk()
    {
        var user = new User(
            ObjectId.GenerateNewId().ToString(),
            "admin@fitlife.dk",
            _passwordService.HashPassword("TestPassword123"),
            Role.Admin,
            null
        );

        // Simulate finding the user in MongoDB
        _repository
            .Setup(r => r.GetByEmailAsync(user.Email))
            .ReturnsAsync(user);

        var request = new LoginRequest
        {
            Email = user.Email,
            Password = "TestPassword123"
        };

        var result = await _controller.Login(request);

        Assert.IsInstanceOfType(
            result, typeof(OkObjectResult));
    }

    // Test 2: Incorrect password returns 401 Unauthorized
    [TestMethod]
    public async Task Login_WithWrongPassword_ShouldReturnUnauthorized()
    {
        var user = new User(
            ObjectId.GenerateNewId().ToString(),
            "admin@fitlife.dk",
            _passwordService.HashPassword("TestPassword123"),
            Role.Admin,
            null
        );

        _repository
            .Setup(r => r.GetByEmailAsync(user.Email))
            .ReturnsAsync(user);

        var request = new LoginRequest
        {
            Email = user.Email,
            Password = "WrongPassword123"
        };

        var result = await _controller.Login(request);

        Assert.IsInstanceOfType(
            result, typeof(UnauthorizedObjectResult));
    }

    // Test 3: Unknown email returns 401 Unauthorized
    [TestMethod]
    public async Task Login_WithUnknownEmail_ShouldReturnUnauthorized()
    {
        _repository
            .Setup(r => r.GetByEmailAsync("unknown@fitlife.dk"))
            .ReturnsAsync((User?)null);

        var request = new LoginRequest
        {
            Email = "unknown@fitlife.dk",
            Password = "TestPassword123"
        };

        var result = await _controller.Login(request);

        Assert.IsInstanceOfType(
            result, typeof(UnauthorizedObjectResult));
    }

    // Test 4: Duplicate email returns 409 Conflict
    [TestMethod]
    public async Task CreateUser_WithDuplicateEmail_ShouldReturnConflict()
    {
        var user = new User(
            ObjectId.GenerateNewId().ToString(),
            "trainer@fitlife.dk",
            "testHash",
            Role.Trainer,
            null
        );

        _repository
            .Setup(r => r.GetByEmailAsync(user.Email))
            .ReturnsAsync(user);

        var request = new CreateUserRequest
        {
            Email = user.Email,
            Password = "TestPassword123",
            Role = Role.Trainer
        };

        var result = await _controller.CreateUser(request);

        Assert.IsInstanceOfType(
            result, typeof(ConflictObjectResult));
    }

    // Test 5: Creating a valid user returns 201 Created
    [TestMethod]
    public async Task CreateUser_WithValidData_ShouldReturnCreated()
    {
        _repository
            .Setup(r => r.GetByEmailAsync("trainer@fitlife.dk"))
            .ReturnsAsync((User?)null);

        _repository
            .Setup(r => r.CreateAsync(It.IsAny<User>()))
            .Returns(Task.CompletedTask);

        var request = new CreateUserRequest
        {
            Email = "trainer@fitlife.dk",
            Password = "TestPassword123",
            Role = Role.Trainer
        };

        var result = await _controller.CreateUser(request);

        Assert.IsInstanceOfType(
            result, typeof(CreatedResult));

        // Verify that the user was saved once
        _repository.Verify(
            r => r.CreateAsync(It.IsAny<User>()),
            Times.Once);
    }

    // Test 6: Member without memberId returns 400 Bad Request
    [TestMethod]
    public async Task CreateMember_WithoutMemberId_ShouldReturnBadRequest()
    {
        _repository
            .Setup(r => r.GetByEmailAsync("member@fitlife.dk"))
            .ReturnsAsync((User?)null);

        var request = new CreateUserRequest
        {
            Email = "member@fitlife.dk",
            Password = "TestPassword123",
            Role = Role.Member,
            MemberId = null
        };

        var result = await _controller.CreateUser(request);

        Assert.IsInstanceOfType(
            result, typeof(BadRequestObjectResult));

        // Verify that an invalid user is not saved
        _repository.Verify(
            r => r.CreateAsync(It.IsAny<User>()),
            Times.Never);
    }

    // Test 7: Get the currently logged-in user
    [TestMethod]
    public async Task Me_WithValidUser_ShouldReturnOk()
    {
        var user = new User(
            ObjectId.GenerateNewId().ToString(),
            "admin@fitlife.dk",
            "testHash",
            Role.Admin,
            null
        );

        _repository
            .Setup(r => r.GetByIdAsync(user.Id))
            .ReturnsAsync(user);

        // Simulate an authenticated user
        var claims = new List<Claim>
        {
            new Claim(ClaimTypes.NameIdentifier, user.Id)
        };

        var identity = new ClaimsIdentity(claims, "Test");

        _controller.ControllerContext = new ControllerContext
        {
            HttpContext = new DefaultHttpContext
            {
                User = new ClaimsPrincipal(identity)
            }
        };

        var result = await _controller.Me();

        Assert.IsInstanceOfType(
            result, typeof(OkObjectResult));
    }

    // Test 8: Existing member can receive a user account
    [TestMethod]
    public async Task CreateMember_WithExistingMemberId_ShouldReturnCreated()
    {
        var memberId = ObjectId.GenerateNewId().ToString();

        // Simulate MemberService finding the member
        SetupMemberServiceResponse(HttpStatusCode.OK);

        _repository
            .Setup(r => r.GetByEmailAsync("member@fitlife.dk"))
            .ReturnsAsync((User?)null);

        _repository
            .Setup(r => r.CreateAsync(It.IsAny<User>()))
            .Returns(Task.CompletedTask);

        var request = new CreateUserRequest
        {
            Email = "member@fitlife.dk",
            Password = "TestPassword123",
            Role = Role.Member,
            MemberId = memberId
        };

        var result = await _controller.CreateUser(request);

        Assert.IsInstanceOfType(
            result, typeof(CreatedResult));

        // Verify that the correct member account was saved
        _repository.Verify(
            r => r.CreateAsync(It.Is<User>(
                u => u.MemberId == memberId &&
                     u.Role == Role.Member)),
            Times.Once);

        // Verify the HTTP endpoint and forwarded token
        _httpHandler.Protected().Verify(
            "SendAsync",
            Times.Once(),
            ItExpr.Is<HttpRequestMessage>(r =>
                r.Method == HttpMethod.Get &&
                r.RequestUri!.AbsolutePath ==
                    "/api/members/" + memberId &&
                r.Headers.Authorization != null &&
                r.Headers.Authorization.Scheme == "Bearer" &&
                r.Headers.Authorization.Parameter ==
                    "test-admin-token"),
            ItExpr.IsAny<CancellationToken>());
    }

    // Test 9: Non-existing member returns 400 Bad Request
    [TestMethod]
    public async Task CreateMember_WithUnknownMemberId_ShouldReturnBadRequest()
    {
        // Simulate MemberService returning 404
        SetupMemberServiceResponse(HttpStatusCode.NotFound);

        _repository
            .Setup(r => r.GetByEmailAsync("member@fitlife.dk"))
            .ReturnsAsync((User?)null);

        var request = new CreateUserRequest
        {
            Email = "member@fitlife.dk",
            Password = "TestPassword123",
            Role = Role.Member,
            MemberId = ObjectId.GenerateNewId().ToString()
        };

        var result = await _controller.CreateUser(request);

        Assert.IsInstanceOfType(
            result, typeof(BadRequestObjectResult));

        // Verify that the user was not saved
        _repository.Verify(
            r => r.CreateAsync(It.IsAny<User>()),
            Times.Never);
    }

    // Test 10: Unavailable MemberService returns 503
    [TestMethod]
    public async Task CreateMember_WhenMemberServiceUnavailable_ShouldReturn503()
    {
        // Simulate MemberService being unavailable
        SetupMemberServiceResponse(
            HttpStatusCode.ServiceUnavailable);

        _repository
            .Setup(r => r.GetByEmailAsync("member@fitlife.dk"))
            .ReturnsAsync((User?)null);

        var request = new CreateUserRequest
        {
            Email = "member@fitlife.dk",
            Password = "TestPassword123",
            Role = Role.Member,
            MemberId = ObjectId.GenerateNewId().ToString()
        };

        var result = await _controller.CreateUser(request);

        Assert.IsInstanceOfType(
            result, typeof(ObjectResult));

        var response = (ObjectResult)result;

        Assert.AreEqual(503, response.StatusCode);

        // Verify that the user was not saved
        _repository.Verify(
            r => r.CreateAsync(It.IsAny<User>()),
            Times.Never);
    }
}