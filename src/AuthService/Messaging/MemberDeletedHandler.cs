using AuthService.Repositories;

namespace AuthService.Messaging;

public interface IMemberDeletedHandler
{
    Task<int> HandleAsync(string memberId, CancellationToken ct = default);
}

/// <summary>
/// Deletes the member's login when MemberService reports MemberDeleted.
/// Without it a deleted member could still log in (found in acceptance test T10).
/// Idempotent: if the same event arrives again there is nothing to delete, and the message is acked.
/// The repository is scoped, so a scope is created per message (the listener is a singleton).
/// </summary>
public class MemberDeletedHandler : IMemberDeletedHandler
{
    private readonly IServiceScopeFactory _scopeFactory;

    public MemberDeletedHandler(IServiceScopeFactory scopeFactory) => _scopeFactory = scopeFactory;

    /// <returns>Number of deleted logins (used for logging).</returns>
    public async Task<int> HandleAsync(string memberId, CancellationToken ct = default)
    {
        using var scope = _scopeFactory.CreateScope();
        var users = scope.ServiceProvider.GetRequiredService<IUserRepository>();
        return (int)await users.DeleteByMemberIdAsync(memberId);
    }
}
