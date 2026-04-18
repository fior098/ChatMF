using Domain.Entities;
using Domain.Ports;
using Microsoft.Extensions.Logging;
using StackExchange.Redis;
using System.Text.Json;

namespace Infrastructure.Persistence;

public sealed class RedisTokenRepository : ITokenRepository
{
    private readonly IConnectionMultiplexer _redis;
    private readonly ILogger<RedisTokenRepository> _logger;

    public RedisTokenRepository(IConnectionMultiplexer redis, ILogger<RedisTokenRepository> logger)
    {
        _redis = redis;
        _logger = logger;
    }

    public async Task SaveAsync(Session session, CancellationToken cancellationToken)
    {
        IDatabase db = _redis.GetDatabase();
        string key = "session:" + session.Token;

        var data = new SessionData(
            session.UserId.ToString(),
            session.ExpiresAt.ToString("O"),
            session.CreatedAt.ToString("O"));

        string json = JsonSerializer.Serialize(data);
        TimeSpan ttl = session.ExpiresAt - DateTime.UtcNow;

        if (ttl > TimeSpan.Zero)
        {
            await db.StringSetAsync(key, json, ttl);

            if (_logger.IsEnabled(LogLevel.Information))
            {
                _logger.LogInformation("Session saved for user {UserId}, TTL: {Ttl}", session.UserId, ttl);
            }
        }
    }

    public async Task<Session?> GetAsync(string token, CancellationToken cancellationToken)
    {
        IDatabase db = _redis.GetDatabase();
        string key = "session:" + token;

        RedisValue value = await db.StringGetAsync(key);

        if (value.IsNullOrEmpty)
        {
            if (_logger.IsEnabled(LogLevel.Debug))
            {
                _logger.LogDebug("Session not found for token");
            }

            return null;
        }

        SessionData? data = JsonSerializer.Deserialize<SessionData>(value.ToString());

        if (data is null)
        {
            return null;
        }

        if (_logger.IsEnabled(LogLevel.Debug))
        {
            _logger.LogDebug("Session found for user {UserId}", data.UserId);
        }

        return new Session(
            token,
            Guid.Parse(data.UserId),
            DateTime.Parse(data.ExpiresAt),
            DateTime.Parse(data.CreatedAt));
    }

    public async Task DeleteAsync(string token, CancellationToken cancellationToken)
    {
        IDatabase db = _redis.GetDatabase();
        string key = "session:" + token;

        await db.KeyDeleteAsync(key);

        if (_logger.IsEnabled(LogLevel.Information))
        {
            _logger.LogInformation("Session deleted");
        }
    }

    private sealed record SessionData(string UserId, string ExpiresAt, string CreatedAt);
}