using MongoDB.Driver;
using AuthService.Repositories;
using AuthService.Services;
using System.Text.Json.Serialization;
using System.Text;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.IdentityModel.Tokens;
using VaultSharp;
using VaultSharp.V1.AuthMethods.Token;
using VaultSharp.V1.Commons;
using AuthService.Clients;
using AuthService.Messaging;
using NLog;
using NLog.Web;

// Initialize NLog for application logging
var logger = NLog.LogManager.Setup()
    .LoadConfigurationFromAppSettings()
    .GetCurrentClassLogger();

logger.Info("Starting AuthService");

try
{
    var builder = WebApplication.CreateBuilder(args);

    // Replace default logging providers with NLog
    builder.Logging.ClearProviders();
    builder.Host.UseNLog();

    // Connect to Vault
    string vaultToken = builder.Configuration["VAULT_TOKEN"]
        ?? throw new InvalidOperationException("VAULT_TOKEN is missing");

    string vaultAddr = builder.Configuration["VAULT_ADDR"]
        ?? throw new InvalidOperationException("VAULT_ADDR is missing");

    // Accept Vault's self-signed certificate (development only)
    var httpClientHandler = new HttpClientHandler();
    httpClientHandler.ServerCertificateCustomValidationCallback =
        (message, cert, chain, errors) => true;

    var authMethod = new TokenAuthMethodInfo(vaultToken);
    var vaultSettings = new VaultClientSettings(vaultAddr, authMethod)
    {
        MyHttpClientProviderFunc = handler => new HttpClient(httpClientHandler)
    };

    IVaultClient vaultClient = new VaultClient(vaultSettings);

    // Register Vault client for dependency injection
    builder.Services.AddSingleton<IVaultClient>(vaultClient);

    // Read JWT issuer and secret from Vault
    Secret<SecretData> jwtSecret =
        await vaultClient.V1.Secrets.KeyValue.V2
            .ReadSecretAsync(path: "jwt", mountPoint: "secret");

    string myIssuer = jwtSecret.Data.Data["Issuer"].ToString()!;
    string mySecret = jwtSecret.Data.Data["Secret"].ToString()!;

    // Controllers and JSON enum conversion
    builder.Services.AddControllers()
        .AddJsonOptions(options =>
        {
            options.JsonSerializerOptions.Converters.Add(
                new JsonStringEnumConverter(allowIntegerValues: false));
        });

    builder.Services.AddOpenApi();

    // Enable standardized error responses
    builder.Services.AddProblemDetails();

    // MongoDB connection
    builder.Services.AddSingleton<IMongoClient>(_ =>
        new MongoClient(
            builder.Configuration["MongoDB:ConnectionString"]
            ?? throw new InvalidOperationException(
                "MongoDB connection string is missing.")));

    builder.Services.AddSingleton<IMongoDatabase>(sp =>
        sp.GetRequiredService<IMongoClient>()
            .GetDatabase("AuthDb"));

    // Dependency injection
    builder.Services.AddScoped<IUserRepository, UserRepository>();
    builder.Services.AddScoped<PasswordService>();

    // Listen for MemberDeleted from MemberService and delete the member's login
    builder.Services.Configure<RabbitMqSettings>(builder.Configuration.GetSection(RabbitMqSettings.SectionName));
    builder.Services.AddSingleton<IMemberDeletedHandler, MemberDeletedHandler>();
    builder.Services.AddSingleton<MemberDeletedMessageProcessor>();
    builder.Services.AddHostedService<MemberDeletedConsumer>();

    // Configure HTTP communication with MemberService
    builder.Services.AddHttpClient<MemberServiceClient>(client =>
    {
        client.BaseAddress = new Uri(
            builder.Configuration["MemberService:BaseUrl"]
            ?? "http://localhost:5004/");

        client.Timeout = TimeSpan.FromSeconds(5);
    })
    .ConfigurePrimaryHttpMessageHandler(() =>
        new HttpClientHandler
        {
            AllowAutoRedirect = false
        });

    // Service for generating JWT tokens
    builder.Services.AddSingleton<JwtService>(
        new JwtService(myIssuer, mySecret));

    // Configure JWT validation
    builder.Services
        .AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
        .AddJwtBearer(options =>
        {
            options.MapInboundClaims = true;
            options.TokenValidationParameters = new TokenValidationParameters
            {
                ValidateIssuer = true,
                ValidateAudience = true,
                ValidateLifetime = true,
                ValidateIssuerSigningKey = true,

                ValidIssuer = myIssuer,
                ValidAudience = "fitlife-api",

                IssuerSigningKey = new SymmetricSecurityKey(
                    Encoding.UTF8.GetBytes(mySecret))
            };
        });

    // Enable authorization
    builder.Services.AddAuthorization();

    // Build the application
    var app = builder.Build();

    // Handle unexpected errors
    app.UseExceptionHandler();

    // Return ProblemDetails for empty error responses
    app.UseStatusCodePages();

    // Create initial admin account if configured
    await AdminSeeder.SeedAsync(app.Services);

    // OpenAPI documentation
    if (app.Environment.IsDevelopment())
    {
        app.MapOpenApi();
    }

    app.UseHttpsRedirection();

    // Authenticate users before checking permissions
    app.UseAuthentication();
    app.UseAuthorization();

    // Enable controller endpoints
    app.MapControllers();


    // Start the application
    app.Run();
}
catch (Exception ex)
{
    // Log unexpected application failures
    logger.Error(ex, "AuthService stopped unexpectedly");
    throw;
}
finally
{
    // Flush logs and release logging resources
    NLog.LogManager.Shutdown();
}
