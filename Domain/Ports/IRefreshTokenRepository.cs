namespace Domain.Ports;

public interface IRefreshTokenRepository
{
    Task SaveAsync(string refreshToken, Guid userId, DateTime expiresAt, CancellationToken ct);
    Task<(Guid? UserId, DateTime? ExpiresAt)> GetAsync(string refreshToken, CancellationToken ct);
    Task DeleteAsync(string refreshToken, CancellationToken ct);
}