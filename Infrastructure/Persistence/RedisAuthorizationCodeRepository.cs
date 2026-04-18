using Domain.Entities;
using Domain.Ports;
using Microsoft.Extensions.Logging;
using StackExchange.Redis;
using System.Text.Json;

namespace Infrastructure.Persistence;

public sealed class RedisAuthorizationCodeRepository : IAuthorizationCodeRepository
{
    private readonly IConnectionMultiplexer _redis;
    private readonly ILogger<RedisAuthorizationCodeRepository> _logger;

    public RedisAuthorizationCodeRepository(IConnectionMultiplexer redis, ILogger<RedisAuthorizationCodeRepository> logger)
    {
        _redis = redis;
        _logger = logger;
    }

    public async Task SaveAsync(AuthorizationCode code, CancellationToken ct)
    {
        var db = _redis.GetDatabase();
        var key = $"authcode:{code.Code}";

        var json = JsonSerializer.Serialize(code);
        var ttl = code.ExpiresAt - DateTime.UtcNow;

        if (ttl > TimeSpan.Zero)
            await db.StringSetAsync(key, json, ttl);
    }

    public async Task<AuthorizationCode?> GetAsync(string code, CancellationToken ct)
    {
        var db = _redis.GetDatabase();
        var key = $"authcode:{code}";

        var value = await db.StringGetAsync(key);
        if (value.IsNullOrEmpty) return null;

        return JsonSerializer.Deserialize<AuthorizationCode>(value!);
    }

    public async Task DeleteAsync(string code, CancellationToken ct)
    {
        var db = _redis.GetDatabase();
        var key = $"authcode:{code}";
        await db.KeyDeleteAsync(key);
    }
}