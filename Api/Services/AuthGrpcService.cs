using Api.Grpc;
using Domain.Services;
using Google.Protobuf.WellKnownTypes;
using Grpc.Core;

namespace Api.Services;

public sealed class AuthGrpcService : AuthService.AuthServiceBase
{
    private readonly IAuthService _auth;
    private readonly ILogger<AuthGrpcService> _logger;

    public AuthGrpcService(IAuthService auth, ILogger<AuthGrpcService> logger)
    {
        _auth = auth;
        _logger = logger;
    }

    public override async Task<IssueTokenResponse> IssueToken(IssueTokenRequest request, ServerCallContext context)
    {
        var result = await _auth.IssueTokenAsync(request.Username, request.Password, context.CancellationToken);

        return new IssueTokenResponse
        {
            Success = result.Success,
            Token = result.Token ?? "",
            ExpiresAtUnix = result.ExpiresAt?.ToUnixTimeSeconds() ?? 0,
            Error = result.Error ?? ""
        };
    }

    public override async Task<ValidateTokenResponse> ValidateToken(ValidateTokenRequest request, ServerCallContext context)
    {
        var result = await _auth.ValidateTokenAsync(request.Token, context.CancellationToken);

        return new ValidateTokenResponse
        {
            Valid = result.Valid,
            UserId = result.UserId?.ToString() ?? "",
            Username = result.Username ?? ""
        };
    }

    public override async Task<RevokeTokenResponse> RevokeToken(RevokeTokenRequest request, ServerCallContext context)
    {
        bool success = await _auth.RevokeTokenAsync(request.Token, context.CancellationToken);

        return new RevokeTokenResponse { Success = success };
    }

    public override async Task<RegisterResponse> Register(RegisterRequest request, ServerCallContext context)
    {
        var result = await _auth.RegisterAsync(request.Username, request.Password, request.Email, context.CancellationToken);

        return new RegisterResponse
        {
            Success = result.Success,
            UserId = result.UserId?.ToString() ?? "",
            Error = result.Error ?? ""
        };
    }

    public override async Task<AuthorizeResponse> Authorize(AuthorizeRequest request, ServerCallContext context)
    {
        var result = await _auth.AuthorizeAsync(
            request.ClientId,
            request.RedirectUri,
            request.Scope,
            request.State,
            request.CodeChallenge,
            request.CodeChallengeMethod,
            request.Username,
            request.Password,
            context.CancellationToken);

        return new AuthorizeResponse
        {
            Success = result.Success,
            Code = result.Code ?? "",
            RedirectUri = result.RedirectUri ?? "",
            State = result.State ?? "",
            Error = result.Error ?? ""
        };
    }

    public override async Task<TokenResponse> Token(TokenRequest request, ServerCallContext context)
    {
        var result = await _auth.ExchangeCodeAsync(
            request.GrantType,
            request.Code,
            request.RedirectUri,
            request.ClientId,
            request.ClientSecret,
            request.RefreshToken,
            request.CodeVerifier,
            context.CancellationToken);

        return new TokenResponse
        {
            Success = result.Success,
            AccessToken = result.AccessToken ?? "",
            TokenType = result.TokenType ?? "",
            ExpiresIn = result.ExpiresIn ?? 0,
            RefreshToken = result.RefreshToken ?? "",
            Scope = result.Scope ?? "",
            Error = result.Error ?? ""
        };
    }

    public override async Task<RefreshTokenResponse> RefreshToken(RefreshTokenRequest request, ServerCallContext context)
    {
        var result = await _auth.ExchangeCodeAsync(
            "refresh_token",
            null,
            null,
            request.ClientId,
            request.ClientSecret,
            request.RefreshToken,
            null,
            context.CancellationToken);

        return new RefreshTokenResponse
        {
            Success = result.Success,
            AccessToken = result.AccessToken ?? "",
            TokenType = result.TokenType ?? "",
            ExpiresIn = result.ExpiresIn ?? 0,
            RefreshToken = result.RefreshToken ?? "",
            Error = result.Error ?? ""
        };
    }

    public override async Task<UserInfoResponse> UserInfo(UserInfoRequest request, ServerCallContext context)
    {
        string? token = context.GetHttpContext()?.Request.Headers.Authorization.ToString().Replace("Bearer ", "");

        if (string.IsNullOrEmpty(token))
            return new UserInfoResponse();

        var result = await _auth.GetUserInfoAsync(token, context.CancellationToken);

        return new UserInfoResponse
        {
            Sub = result.Sub ?? "",
            Username = result.Username ?? "",
            Email = result.Email ?? ""
        };
    }
}