using Domain.Entities;
using Domain.Ports;
using Domain.Services;
using FluentAssertions;
using NSubstitute;
using System.Security.Cryptography;
using System.Text;

namespace AuthTests;

public sealed class AuthServiceTests
{
    private readonly IUserRepository userRepository;
    private readonly ITokenRepository tokenRepository;
    private readonly AuthService authService;

    public AuthServiceTests()
    {
        userRepository = Substitute.For<IUserRepository>();
        tokenRepository = Substitute.For<ITokenRepository>();
        authService = new AuthService(userRepository, tokenRepository, TimeSpan.FromHours(1));
    }

    [Fact]
    public async Task IssueTokenWithValidCredentialsReturnsToken()
    {
        var user = new User(Guid.NewGuid(), "alice", HashPassword("password"), DateTime.UtcNow);
        userRepository.GetByUsernameAsync("alice", Arg.Any<CancellationToken>()).Returns(user);

        IssueTokenResult result = await authService.IssueTokenAsync("alice", "password", CancellationToken.None);

        result.Success.Should().BeTrue();
        result.Token.Should().NotBeNullOrEmpty();
        result.Token.Should().HaveLength(64);
        result.ExpiresAt.Should().BeAfter(DateTime.UtcNow);
        result.Error.Should().BeNull();

        await tokenRepository.Received(1).SaveAsync(Arg.Any<Session>(), Arg.Any<CancellationToken>());
    }

    [Fact]
    public async Task IssueTokenWithInvalidPasswordReturnsError()
    {
        var user = new User(Guid.NewGuid(), "alice", HashPassword("password"), DateTime.UtcNow);
        userRepository.GetByUsernameAsync("alice", Arg.Any<CancellationToken>()).Returns(user);

        IssueTokenResult result = await authService.IssueTokenAsync("alice", "wrongpassword", CancellationToken.None);

        result.Success.Should().BeFalse();
        result.Token.Should().BeNull();
        result.Error.Should().Be("Invalid password");

        await tokenRepository.DidNotReceive().SaveAsync(Arg.Any<Session>(), Arg.Any<CancellationToken>());
    }

    [Fact]
    public async Task IssueTokenWhenUserNotFoundReturnsError()
    {
        userRepository.GetByUsernameAsync("unknown", Arg.Any<CancellationToken>()).Returns((User?)null);

        IssueTokenResult result = await authService.IssueTokenAsync("unknown", "password", CancellationToken.None);

        result.Success.Should().BeFalse();
        result.Token.Should().BeNull();
        result.Error.Should().Be("User not found");

        await tokenRepository.DidNotReceive().SaveAsync(Arg.Any<Session>(), Arg.Any<CancellationToken>());
    }

    [Fact]
    public async Task ValidateTokenWithValidTokenReturnsUserInfo()
    {
        var userId = Guid.NewGuid();
        var session = new Session("validtoken123", userId, DateTime.UtcNow.AddHours(1), DateTime.UtcNow);
        var user = new User(userId, "alice", "hash", DateTime.UtcNow);

        tokenRepository.GetAsync("validtoken123", Arg.Any<CancellationToken>()).Returns(session);
        userRepository.GetByIdAsync(userId, Arg.Any<CancellationToken>()).Returns(user);

        ValidateTokenResult result = await authService.ValidateTokenAsync("validtoken123", CancellationToken.None);

        result.Valid.Should().BeTrue();
        result.UserId.Should().Be(userId);
        result.Username.Should().Be("alice");
    }

    [Fact]
    public async Task ValidateTokenWithExpiredTokenReturnsInvalid()
    {
        var session = new Session("expiredtoken", Guid.NewGuid(), DateTime.UtcNow.AddHours(-1), DateTime.UtcNow.AddHours(-2));
        tokenRepository.GetAsync("expiredtoken", Arg.Any<CancellationToken>()).Returns(session);

        ValidateTokenResult result = await authService.ValidateTokenAsync("expiredtoken", CancellationToken.None);

        result.Valid.Should().BeFalse();
        result.UserId.Should().BeNull();
        result.Username.Should().BeNull();
    }

    [Fact]
    public async Task ValidateTokenWhenTokenNotFoundReturnsInvalid()
    {
        tokenRepository.GetAsync("nonexistent", Arg.Any<CancellationToken>()).Returns((Session?)null);

        ValidateTokenResult result = await authService.ValidateTokenAsync("nonexistent", CancellationToken.None);

        result.Valid.Should().BeFalse();
    }

    [Fact]
    public async Task RevokeTokenWithExistingTokenReturnsTrue()
    {
        var session = new Session("tokentorevoke", Guid.NewGuid(), DateTime.UtcNow.AddHours(1), DateTime.UtcNow);
        tokenRepository.GetAsync("tokentorevoke", Arg.Any<CancellationToken>()).Returns(session);

        bool result = await authService.RevokeTokenAsync("tokentorevoke", CancellationToken.None);

        result.Should().BeTrue();
        await tokenRepository.Received(1).DeleteAsync("tokentorevoke", Arg.Any<CancellationToken>());
    }

    [Fact]
    public async Task RevokeTokenWhenTokenNonExistentReturnsFalse()
    {
        tokenRepository.GetAsync("nonexistent", Arg.Any<CancellationToken>()).Returns((Session?)null);

        bool result = await authService.RevokeTokenAsync("nonexistent", CancellationToken.None);

        result.Should().BeFalse();
        await tokenRepository.DidNotReceive().DeleteAsync(Arg.Any<string>(), Arg.Any<CancellationToken>());
    }

    private static string HashPassword(string password)
    {
        byte[] bytes = SHA256.HashData(Encoding.UTF8.GetBytes(password));
        return Convert.ToHexString(bytes).ToLowerInvariant();
    }
}