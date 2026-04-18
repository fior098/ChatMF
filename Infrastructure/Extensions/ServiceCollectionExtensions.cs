using Domain.Ports;
using Domain.Services;
using Infrastructure.Persistence;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using StackExchange.Redis;

namespace Infrastructure.Extensions;

public static class ServiceCollectionExtensions
{
    public static IServiceCollection AddInfrastructure(
        this IServiceCollection services,
        string postgresConnection,
        string redisConnection,
        TimeSpan tokenTtl,
        string jwtSecret)
    {
        services.AddSingleton<IConnectionMultiplexer>(_ =>
            ConnectionMultiplexer.Connect(redisConnection));

        services.AddSingleton<IUserRepository>(sp =>
            new PostgresUserRepository(
                postgresConnection,
                sp.GetRequiredService<ILogger<PostgresUserRepository>>()));

        services.AddSingleton<IOAuthClientRepository, InMemoryOAuthClientRepository>();

        services.AddSingleton<IAuthorizationCodeRepository>(sp =>
            new RedisAuthorizationCodeRepository(
                sp.GetRequiredService<IConnectionMultiplexer>(),
                sp.GetRequiredService<ILogger<RedisAuthorizationCodeRepository>>()));

        services.AddSingleton<IRefreshTokenRepository>(sp =>
            new RedisRefreshTokenRepository(
                sp.GetRequiredService<IConnectionMultiplexer>(),
                sp.GetRequiredService<ILogger<RedisRefreshTokenRepository>>()));

        services.AddSingleton<IAuthService>(sp =>
            new AuthService(
                sp.GetRequiredService<IUserRepository>(),
                sp.GetRequiredService<IOAuthClientRepository>(),
                sp.GetRequiredService<IAuthorizationCodeRepository>(),
                sp.GetRequiredService<IRefreshTokenRepository>(),
                tokenTtl,
                jwtSecret));

        return services;
    }
}