using System.Security.Claims;
using AuthService.Data;
using AuthService.Models;
using AuthService.Services;
using Microsoft.AspNetCore.Authorization;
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
    [ProducesResponseType(typeof(ErreurApi), StatusCodes.Status423Locked)]
    public async Task<IActionResult> Login([FromBody] LoginRequest request)
    {
        var user = await _userManager.FindByNameAsync(request.Identifiant);

        // Identifiant inconnu : même message que pour un mauvais mot de passe
        if (user is null)
            return Unauthorized(ErreurApi.Creer(
                "IDENTIFIANTS_INVALIDES", "Identifiant ou mot de passe incorrect.", Request.Path));

        // US22 : compte déjà bloqué → on refuse sans même vérifier le mot de passe
        if (await _userManager.IsLockedOutAsync(user))
            return CompteBloque();

        // Mauvais mot de passe : compteur d'échecs + 1 (au 3e, Identity bloque le compte)
        if (!await _userManager.CheckPasswordAsync(user, request.MotDePasse))
        {
            await _userManager.AccessFailedAsync(user);

            if (await _userManager.IsLockedOutAsync(user))
                return CompteBloque();

            return Unauthorized(ErreurApi.Creer(
                "IDENTIFIANTS_INVALIDES", "Identifiant ou mot de passe incorrect.", Request.Path));
        }

        // RG29 : un compte désactivé ne peut pas se connecter
        if (!user.EstActif)
            return StatusCode(StatusCodes.Status403Forbidden, ErreurApi.Creer(
                "COMPTE_DESACTIVE", "Ce compte est désactivé. Contactez l'administrateur.", Request.Path));

        // Connexion réussie : on remet le compteur d'échecs à zéro
        await _userManager.ResetAccessFailedCountAsync(user);

        var roles = await _userManager.GetRolesAsync(user);
        var (jeton, expirationUtc) = _jwt.CreerJeton(user, roles);

        return Ok(new LoginResponse(
            jeton,
            "Bearer",
            expirationUtc.ToLocalTime().ToString("yyyy-MM-ddTHH:mm:ss"),
            new UtilisateurDto(user.Id, user.UserName!, user.NomComplet, roles)));
    }
    
    /// <summary>Qui suis-je ? Renvoie le compte connecté et ses rôles (lus en base, donc à jour).</summary>
    [Authorize]
    [HttpGet("me")]
    [ProducesResponseType(typeof(UtilisateurDto), StatusCodes.Status200OK)]
    [ProducesResponseType(typeof(ErreurApi), StatusCodes.Status401Unauthorized)]
    public async Task<IActionResult> Me()
    {
        var user = await UtilisateurConnecte();

        if (user is null || !user.EstActif)
            return Unauthorized(ErreurApi.Creer(
                "NON_AUTHENTIFIE", "Ce compte n'est plus actif. Connectez-vous à nouveau.", Request.Path));

        var roles = await _userManager.GetRolesAsync(user);
        return Ok(new UtilisateurDto(user.Id, user.UserName!, user.NomComplet, roles));
    }

    /// <summary>Déconnexion : invalide tous les jetons de ce compte (cas 1.4).</summary>
    [Authorize]
    [HttpPost("logout")]
    [ProducesResponseType(StatusCodes.Status204NoContent)]
    [ProducesResponseType(typeof(ErreurApi), StatusCodes.Status401Unauthorized)]
    public async Task<IActionResult> Logout()
    {
        var user = await UtilisateurConnecte();
        if (user is null)
            return Unauthorized(ErreurApi.Creer(
                "NON_AUTHENTIFIE", "Jeton absent, invalide ou expiré. Connectez-vous.", Request.Path));

        await _userManager.UpdateSecurityStampAsync(user);
        return NoContent();
    }

    // Réponse 423 commune (compte bloqué)
        /// <summary>Changer son mot de passe (cas 1.5). Après le changement, il faut se reconnecter.</summary>
    [Authorize]
    [HttpPost("change-password")]
    [ProducesResponseType(StatusCodes.Status204NoContent)]
    [ProducesResponseType(typeof(ErreurApi), StatusCodes.Status400BadRequest)]
    [ProducesResponseType(typeof(ErreurApi), StatusCodes.Status401Unauthorized)]
    public async Task<IActionResult> ChangePassword([FromBody] ChangePasswordRequest request)
    {
        var user = await UtilisateurConnecte();
        if (user is null)
            return Unauthorized(ErreurApi.Creer(
                "NON_AUTHENTIFIE", "Jeton absent, invalide ou expiré. Connectez-vous.", Request.Path));

        // Le nouveau mot de passe doit être saisi deux fois de la même façon
        if (request.NouveauMotDePasse != request.ConfirmationMotDePasse)
            return BadRequest(ErreurApi.Creer(
                "VALIDATION_ECHOUEE", "Les données envoyées sont invalides.", Request.Path,
                new List<DetailErreur> { new("confirmationMotDePasse", "La confirmation ne correspond pas au nouveau mot de passe.") }));

        // Identity vérifie l'ancien mot de passe ET les règles du nouveau
        var resultat = await _userManager.ChangePasswordAsync(user, request.AncienMotDePasse, request.NouveauMotDePasse);

        if (!resultat.Succeeded)
        {
            // Ancien mot de passe faux
            if (resultat.Errors.Any(e => e.Code == "PasswordMismatch"))
                return BadRequest(ErreurApi.Creer(
                    "ANCIEN_MOT_DE_PASSE_INCORRECT", "L'ancien mot de passe est incorrect.", Request.Path));

            // Nouveau mot de passe trop faible : on donne chaque raison, en français
            var raisons = resultat.Errors
                .Select(e => new DetailErreur("nouveauMotDePasse", TraduireErreur(e)))
                .ToList();
            return BadRequest(ErreurApi.Creer(
                "MOT_DE_PASSE_TROP_FAIBLE", "Le nouveau mot de passe ne respecte pas les règles.", Request.Path, raisons));
        }

        // Réussi. Identity a changé le security stamp : les anciens jetons ne marchent plus.
        return NoContent();
    }

    // Traduit les messages d'Identity (en anglais) en français
    private static string TraduireErreur(IdentityError e) => e.Code switch
    {
        "PasswordTooShort"               => "Au moins 8 caractères.",
        "PasswordRequiresDigit"          => "Au moins un chiffre (0-9).",
        "PasswordRequiresLower"          => "Au moins une lettre minuscule (a-z).",
        "PasswordRequiresUpper"          => "Au moins une lettre majuscule (A-Z).",
        "PasswordRequiresNonAlphanumeric"=> "Au moins un caractère spécial (! @ # _ …).",
        _                                => e.Description
    };
    private IActionResult CompteBloque() =>
        StatusCode(StatusCodes.Status423Locked, ErreurApi.Creer(
            "COMPTE_BLOQUE",
            "Compte bloqué après plusieurs échecs. Réessayez dans 15 minutes ou contactez l'administrateur.",
            Request.Path));

    // Retrouve le compte à partir de l'identifiant (sub) contenu dans le jeton
    private async Task<ApplicationUser?> UtilisateurConnecte()
    {
        var id = User.FindFirstValue(ClaimTypes.NameIdentifier) ?? User.FindFirstValue("sub");
        return id is null ? null : await _userManager.FindByIdAsync(id);
    }
}
