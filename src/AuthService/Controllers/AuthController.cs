using AuthService.Domain;
using AuthService.Dtos;
using AuthService.Repositories;
using AuthService.Services;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using MongoDB.Bson;
using MongoDB.Driver;
using System.Security.Claims;
using System.Text;
using System.Net.Http.Headers;
using System.Text.RegularExpressions;
using AuthService.Clients;


namespace AuthService.Controllers;

[ApiController]
[Route("api/auth")]
public class AuthController : ControllerBase
{
    // Required services
    private readonly IUserRepository _userRepository;
    private readonly PasswordService _passwordService;
    private readonly JwtService _jwtService;
    private readonly MemberServiceClient _memberServiceClient;

    // Dependency injection
    public AuthController(
        IUserRepository userRepository,
        PasswordService passwordService,
        JwtService jwtService,
        MemberServiceClient memberServiceClient)
    {
        _userRepository = userRepository;
        _passwordService = passwordService;
        _jwtService = jwtService;
        _memberServiceClient = memberServiceClient;
    }

    // Create standardized error responses
    private ProblemDetails CreateError(
        int status, string title, string code)
    {
        return new ProblemDetails
        {
            Type = $"https://fitlife.dk/errors/{code.ToLowerInvariant().Replace('_', '-')}",
            Title = title,
            Status = status,
            Extensions =
            {
                ["code"] = code
            }
        };
    }

    // POST: /api/auth/login
    // Public endpoint for logging in and receiving a JWT
    [AllowAnonymous]
    [HttpPost("login")]
    public async Task<IActionResult> Login(LoginRequest request)
    {
        // Check password length for BCrypt
        if (Encoding.UTF8.GetByteCount(request.Password) > 72)
        {
            return BadRequest(CreateError(
                400,
                "Password is too long",
                "VALIDATION_ERROR"));
        }

        // Find user by email
        var user = await _userRepository
            .GetByEmailAsync(request.Email);

        // Validate email and password
        if (user == null ||
            !_passwordService.VerifyPassword(
                request.Password, user.PasswordHash))
        {
            return Unauthorized(CreateError(
                401,
                "Invalid credentials",
                "INVALID_CREDENTIALS"));
        }

        // Generate JWT token
        var token = _jwtService.GenerateToken(user);

        // Return token valid for 60 minutes
        return Ok(new TokenResponse
        {
            AccessToken = token,
            TokenType = "Bearer",
            ExpiresIn = 3600
        });
    }

    // POST: /api/auth/users
    // Only admins can create new user accounts
    [Authorize(Roles = "Admin")]
    [HttpPost("users")]
    public async Task<IActionResult> CreateUser(
        CreateUserRequest request)
    {
        // Validate role and password length
        if (request.Role == null ||
            !Enum.IsDefined(request.Role.Value) ||
            Encoding.UTF8.GetByteCount(request.Password) > 72)
        {
            return BadRequest(CreateError(
                400,
                "Invalid role or password",
                "VALIDATION_ERROR"));
        }

        // Validate member ID format if provided
        if (request.MemberId != null &&
            !Regex.IsMatch(request.MemberId, "^[a-f0-9]{24}$"))
        {
            return BadRequest(CreateError(
                400,
                "Invalid member ID",
                "VALIDATION_ERROR"));
        }

        // Check if email already exists
        var existingUser = await _userRepository
            .GetByEmailAsync(request.Email);

        if (existingUser != null)
        {
            return Conflict(CreateError(
                409,
                "Email already exists",
                "EMAIL_TAKEN"));
        }

        // Members must have a valid member ID
        if (request.Role == Role.Member &&
            !ObjectId.TryParse(request.MemberId, out _))
        {
            return BadRequest(CreateError(
                400,
                "Valid member ID is required",
                "VALIDATION_ERROR"));
        }

        // Verify that the member exists in MemberService
        if (request.Role == Role.Member)
        {
            // Read the Admin JWT from the request
            var authorization =
                Request.Headers.Authorization.ToString();

            if (!AuthenticationHeaderValue.TryParse(
                    authorization, out var header) ||
                !header.Scheme.Equals(
                    "Bearer", StringComparison.OrdinalIgnoreCase) ||
                string.IsNullOrWhiteSpace(header.Parameter))
            {
                return Unauthorized(CreateError(
                    401,
                    "Invalid authorization token",
                    "UNAUTHORIZED"));
            }

            try
            {
                // Check the member through the MemberService API
                var memberExists = await _memberServiceClient
                    .MemberExistsAsync(
                        request.MemberId!,
                        header.Parameter);

                if (!memberExists)
                {
                    return BadRequest(CreateError(
                        400,
                        "Member does not exist",
                        "MEMBER_NOT_FOUND"));
                }
            }
            catch (HttpRequestException)
            {
                // Handle MemberService communication errors
                return StatusCode(503, CreateError(
                    503,
                    "MemberService unavailable",
                    "MEMBER_SERVICE_UNAVAILABLE"));
            }
            catch (TaskCanceledException)
            {
                // Handle MemberService timeout
                return StatusCode(503, CreateError(
                    503,
                    "MemberService request timed out",
                    "MEMBER_SERVICE_UNAVAILABLE"));
            }
        }

        // Hash password before storing it
        var passwordHash = _passwordService
            .HashPassword(request.Password);

        // Create user with a unique MongoDB ID
        var user = new User(
            ObjectId.GenerateNewId().ToString(),
            request.Email,
            passwordHash,
            request.Role.Value,
            request.MemberId
        );

        // Save user in MongoDB
        try
        {
            await _userRepository.CreateAsync(user);
        }
        catch (MongoWriteException ex)
            when (ex.WriteError.Category ==
                  ServerErrorCategory.DuplicateKey)
        {
            return Conflict(CreateError(
                409,
                "Email already exists",
                "EMAIL_TAKEN"));
        }

        // Return 201 Created without exposing password hash
        return Created($"/api/auth/users/{user.Id}",
            new UserResponse
            {
                Id = user.Id,
                Email = user.Email,
                Role = user.Role,
                MemberId = user.MemberId,
                CreatedAt = user.CreatedAt
            });
    }

    // GET: /api/auth/me
    // Returns information about the currently logged-in user
    [Authorize]
    [HttpGet("me")]
    public async Task<IActionResult> Me()
    {
        // Get user ID from the JWT
        var userId = User.FindFirst("sub")?.Value
                     ?? User.FindFirst(ClaimTypes.NameIdentifier)?.Value;

        if (userId == null)
        {
            return Unauthorized(CreateError(
                401,
                "Invalid user identity",
                "UNAUTHORIZED"));
        }

        // Find user in MongoDB
        var user = await _userRepository.GetByIdAsync(userId);

        if (user == null)
        {
            return Unauthorized(CreateError(
                401,
                "User not found",
                "UNAUTHORIZED"));
        }

        // Return user information without password hash
        return Ok(new UserResponse
        {
            Id = user.Id,
            Email = user.Email,
            Role = user.Role,
            MemberId = user.MemberId,
            CreatedAt = user.CreatedAt
        });
    }
}