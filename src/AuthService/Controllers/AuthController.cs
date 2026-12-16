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
    private readonly ILogger<AuthController> _logger;

    // Dependency injection
    public AuthController(
        IUserRepository userRepository,
        PasswordService passwordService,
        JwtService jwtService,
        MemberServiceClient memberServiceClient,
        ILogger<AuthController> logger)
    {
        _userRepository = userRepository;
        _passwordService = passwordService;
        _jwtService = jwtService;
        _memberServiceClient = memberServiceClient;
        _logger = logger;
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
            _logger.LogWarning("Login failed: invalid password length");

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
            _logger.LogWarning("Login failed: invalid credentials");

            return Unauthorized(CreateError(
                401,
                "Invalid credentials",
                "INVALID_CREDENTIALS"));
        }

        // Generate JWT token
        var token = _jwtService.GenerateToken(user);

        // Log successful authentication
        _logger.LogInformation("User login successful");

        // Return token valid for 60 minutes
        return Ok(new TokenResponse
        {
            AccessToken = token,
            TokenType = "Bearer",
            ExpiresIn = 3600
        });
    }

    // GET: /api/auth/users
    // Only admins can retrieve all user accounts
    [Authorize(Roles = "Admin")]
    [HttpGet("users")]
    public async Task<IActionResult> GetAllUsers()
    {
        var users = await _userRepository.GetAllAsync();

        var response = users
            .OrderBy(u => u.Email)
            .Select(u => new UserResponse
            {
                Id = u.Id,
                Email = u.Email,
                Role = u.Role,
                MemberId = u.MemberId,
                CreatedAt = u.CreatedAt
            })
            .ToList();

        _logger.LogInformation(
            "Retrieved {Count} user accounts",
            response.Count);

        return Ok(response);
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
            _logger.LogWarning(
                "User creation failed: invalid role or password length");

            return BadRequest(CreateError(
                400,
                "Invalid role or password",
                "VALIDATION_ERROR"));
        }

        // Validate member ID format if provided
        if (request.MemberId != null &&
            !ObjectId.TryParse(request.MemberId, out _))
        {
            _logger.LogWarning(
                "User creation failed: invalid member ID");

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
            _logger.LogWarning(
                "User creation failed: email already exists");

            return Conflict(CreateError(
                409,
                "Email already exists",
                "EMAIL_TAKEN"));
        }

        // Members must have a valid member ID
        if (request.Role == Role.Member &&
            !ObjectId.TryParse(request.MemberId, out _))
        {
            _logger.LogWarning(
                "User creation failed: valid member ID required");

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
                _logger.LogWarning(
                    "User creation failed: invalid authorization");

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
                    _logger.LogWarning(
                        "User creation failed: member not found");

                    return BadRequest(CreateError(
                        400,
                        "Member does not exist",
                        "MEMBER_NOT_FOUND"));
                }
            }
            catch (HttpRequestException)
            {
                // Log MemberService communication errors
                _logger.LogError("MemberService unavailable");

                return StatusCode(503, CreateError(
                    503,
                    "MemberService unavailable",
                    "MEMBER_SERVICE_UNAVAILABLE"));
            }
            catch (TaskCanceledException)
            {
                // Log MemberService timeout
                _logger.LogError("MemberService request timed out");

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
            _logger.LogWarning(
                "User creation failed: duplicate email");

            return Conflict(CreateError(
                409,
                "Email already exists",
                "EMAIL_TAKEN"));
        }

        // Log successful user creation
        _logger.LogInformation(
            "User created successfully with role {Role}",
            user.Role);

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

    // DELETE: /api/auth/users/{id}
    // Only admins can delete user accounts (cannot delete own account)
    [Authorize(Roles = "Admin")]
    [HttpDelete("users/{id}")]
    public async Task<IActionResult> DeleteUser(string id)
    {
        var currentUserId = User.FindFirst("sub")?.Value
            ?? User.FindFirst(ClaimTypes.NameIdentifier)?.Value;

        if (!string.IsNullOrWhiteSpace(currentUserId) &&
            string.Equals(currentUserId, id, StringComparison.Ordinal))
        {
            _logger.LogWarning(
                "User deletion failed: admin attempted to delete own account");

            return BadRequest(CreateError(
                400,
                "Cannot delete your own account",
                "CANNOT_DELETE_SELF"));
        }

        var deleted = await _userRepository.DeleteAsync(id);

        if (!deleted)
        {
            _logger.LogWarning(
                "User deletion failed: user not found");

            return NotFound(CreateError(
                404,
                "User not found",
                "USER_NOT_FOUND"));
        }

        _logger.LogInformation("User deleted successfully");

        return NoContent();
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
            _logger.LogWarning(
                "User profile request failed: invalid identity");

            return Unauthorized(CreateError(
                401,
                "Invalid user identity",
                "UNAUTHORIZED"));
        }

        // Find user in MongoDB
        var user = await _userRepository.GetByIdAsync(userId);

        if (user == null)
        {
            _logger.LogWarning(
                "User profile request failed: user not found");

            return Unauthorized(CreateError(
                401,
                "User not found",
                "UNAUTHORIZED"));
        }

        // Log successful profile retrieval
        _logger.LogInformation(
            "User profile retrieved successfully");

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
