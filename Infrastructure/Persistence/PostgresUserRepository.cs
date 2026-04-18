using Domain.Entities;
using Domain.Ports;
using Microsoft.Extensions.Logging;
using Npgsql;

namespace Infrastructure.Persistence;

public sealed class PostgresUserRepository : IUserRepository
{
    private readonly string _connectionString;
    private readonly ILogger<PostgresUserRepository> _logger;

    public PostgresUserRepository(string connectionString, ILogger<PostgresUserRepository> logger)
    {
        _connectionString = connectionString;
        _logger = logger;
    }

    public async Task<User?> GetByUsernameAsync(string username, CancellationToken ct)
    {
        const string sql = "SELECT id, username, email, password_hash, created_at FROM users WHERE username = @username";

        await using var conn = new NpgsqlConnection(_connectionString);
        await conn.OpenAsync(ct);

        await using var cmd = new NpgsqlCommand(sql, conn);
        cmd.Parameters.AddWithValue("@username", username);

        await using var reader = await cmd.ExecuteReaderAsync(ct);

        if (!await reader.ReadAsync(ct))
            return null;

        return new User(
            reader.GetGuid(0),
            reader.GetString(1),
            reader.GetString(2),
            reader.GetString(3),
            reader.GetDateTime(4));
    }

    public async Task<User?> GetByIdAsync(Guid id, CancellationToken ct)
    {
        const string sql = "SELECT id, username, email, password_hash, created_at FROM users WHERE id = @id";

        await using var conn = new NpgsqlConnection(_connectionString);
        await conn.OpenAsync(ct);

        await using var cmd = new NpgsqlCommand(sql, conn);
        cmd.Parameters.AddWithValue("@id", id);

        await using var reader = await cmd.ExecuteReaderAsync(ct);

        if (!await reader.ReadAsync(ct))
            return null;

        return new User(
            reader.GetGuid(0),
            reader.GetString(1),
            reader.GetString(2),
            reader.GetString(3),
            reader.GetDateTime(4));
    }

    public async Task CreateAsync(User user, CancellationToken ct)
    {
        const string sql = @"
            INSERT INTO users (id, username, email, password_hash, created_at)
            VALUES (@id, @username, @email, @password_hash, @created_at)";

        await using var conn = new NpgsqlConnection(_connectionString);
        await conn.OpenAsync(ct);

        await using var cmd = new NpgsqlCommand(sql, conn);
        cmd.Parameters.AddWithValue("@id", user.Id);
        cmd.Parameters.AddWithValue("@username", user.Username);
        cmd.Parameters.AddWithValue("@email", user.Email);
        cmd.Parameters.AddWithValue("@password_hash", user.PasswordHash);
        cmd.Parameters.AddWithValue("@created_at", user.CreatedAt);

        await cmd.ExecuteNonQueryAsync(ct);
    }
}