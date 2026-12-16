using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Text;
using AuthService.Data;
using Microsoft.IdentityModel.Tokens;
namespace AuthService.Services;

// Fabrique le jeton JWT (le « badge » signé)
public class JwtTokenService
{
    private readonly IConfiguration _config;

    public JwtTokenService(IConfiguration config) => _config = config;

    public (string Jeton, DateTime ExpirationUtc) CreerJeton(ApplicationUser user, IList<string> roles)
    {
        var minutes = int.Parse(_config["Jwt:ExpirationMinutes"] ?? "60");
        var expiration = DateTime.UtcNow.AddMinutes(minutes);

        // Ce que contient le jeton : identifiant, nom, rôles (+ expiration)
        var claims = new List<Claim>
        {
            new(JwtRegisteredClaimNames.Sub, user.Id),
            new(JwtRegisteredClaimNames.UniqueName, user.UserName!),
                        new("nom", user.NomComplet),
            new("stamp", user.SecurityStamp ?? string.Empty),   // pour la déconnexion (cas 1.4)
            new(JwtRegisteredClaimNames.Jti, Guid.NewGuid().ToString())
        };
        claims.AddRange(roles.Select(r => new Claim(ClaimTypes.Role, r)));

        // Signature avec la clé du .env (la Gateway utilisera la même)
        var cle = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(_config["Jwt:Key"]!));
        var jeton = new JwtSecurityToken(
            issuer: _config["Jwt:Issuer"],
            audience: _config["Jwt:Audience"],
            claims: claims,
            expires: expiration,
            signingCredentials: new SigningCredentials(cle, SecurityAlgorithms.HmacSha256));

        return (new JwtSecurityTokenHandler().WriteToken(jeton), expiration);
    }
}