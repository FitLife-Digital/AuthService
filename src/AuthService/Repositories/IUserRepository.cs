using AuthService.Domain;

namespace AuthService.Repositories;

public interface IUserRepository
{
    Task<List<User>> GetAllAsync();
    Task<User?> GetByIdAsync(string id);
    Task<User?> GetByEmailAsync(string email);
    Task CreateAsync(User user);
    Task<bool> DeleteAsync(string id);
    Task<long> DeleteByMemberIdAsync(string memberId);
}