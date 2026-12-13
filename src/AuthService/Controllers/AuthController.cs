using AuthService.Data;
using AuthService.Models;
using AuthService.Services;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;

namespace AuthService.Controllers;

[ApiController]
[Route("api/v1/auth")]
[Produces("application/json")]
public class AuthController : ControllerBase
{
    private readonly UserManager<ApplicationUser> _userManager;
    private readonly JwtTokenService _jwt;

    public AuthController(UserManager<ApplicationUser> userManager, JwtTokenService jwt)
    {
        _userManager = userManager;
        _jwt = jwt;
    }

    /// <summary>Connexion : vérifie l'identifiant et le mot de passe, renvoie un jeton JWT.</summary>
    [HttpPost("login")]
    [ProducesResponseType(typeof(LoginResponse), StatusCodes.Status200OK)]
    [ProducesResponseType(typeof(ErreurApi), StatusCodes.Status400BadRequest)]
    [ProducesResponseType(typeof(ErreurApi), StatusCodes.Status401Unauthorized)]
    [ProducesResponseType(typeof(ErreurApi), StatusCodes.Status403Forbidden)]
    public async Task<IActionResult> Login([FromBody] LoginRequest request)
    {
        var user = await _userManager.FindByNameAsync(request.Identifiant);

        // Même message si l'identifiant OU le mot de passe est faux (on ne dit pas lequel)
        if (user is null || !await _userManager.CheckPasswordAsync(user, request.MotDePasse))
            return Unauthorized(ErreurApi.Creer(
                "IDENTIFIANTS_INVALIDES", "Identifiant ou mot de passe incorrect.", Request.Path));

        // RG29 : un compte désactivé ne peut pas se connecter
        if (!user.EstActif)
            return StatusCode(StatusCodes.Status403Forbidden, ErreurApi.Creer(
                "COMPTE_DESACTIVE", "Ce compte est désactivé. Contactez l'administrateur.", Request.Path));

        var roles = await _userManager.GetRolesAsync(user);
        var (jeton, expirationUtc) = _jwt.CreerJeton(user, roles);

        return Ok(new LoginResponse(
            jeton,
            "Bearer",
            expirationUtc.ToLocalTime().ToString("yyyy-MM-ddTHH:mm:ss"),
            new UtilisateurDto(user.Id, user.UserName!, user.NomComplet, roles)));
    }
}