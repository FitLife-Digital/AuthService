using MongoDB.Driver;
using AuthService.Domain;

namespace AuthService.Repositories;

public class UserRepository : IUserRepository
{
    private readonly IMongoCollection<User> _users;

    private readonly Collation _emailCollation =
        new Collation("en", strength: CollationStrength.Secondary);

    public UserRepository(IMongoDatabase database)
    {
        _users = database.GetCollection<User>("users");

        var indexKeys = Builders<User>.IndexKeys
            .Ascending(u => u.Email);

        var indexOptions = new CreateIndexOptions
        {
            Name = "unique_email",
            Unique = true,
            Collation = _emailCollation
        };

        _users.Indexes.CreateOne(
            new CreateIndexModel<User>(indexKeys, indexOptions));
    }

    public async Task<List<User>> GetAllAsync()
    {
        return await _users.Find(_ => true)
            .ToListAsync();
    }

    public async Task<User?> GetByIdAsync(string id)
    {
        return await _users.Find(u => u.Id == id)
            .FirstOrDefaultAsync();
    }

    public async Task<User?> GetByEmailAsync(string email)
    {
        var options = new FindOptions
        {
            Collation = _emailCollation
        };

        return await _users.Find(u => u.Email == email, options)
            .FirstOrDefaultAsync();
    }

    public async Task CreateAsync(User user)
    {
        await _users.InsertOneAsync(user);
    }

    public async Task<bool> DeleteAsync(string id)
    {
        var result = await _users.DeleteOneAsync(u => u.Id == id);
        return result.DeletedCount > 0;
    }
}