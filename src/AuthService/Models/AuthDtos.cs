using System.ComponentModel.DataAnnotations;

namespace AuthService.Models;

// Ce que le client envoie pour se connecter
public record LoginRequest(
    [Required(ErrorMessage = "L'identifiant est obligatoire.")] string Identifiant,
    [Required(ErrorMessage = "Le mot de passe est obligatoire.")] string MotDePasse);

// L'utilisateur connecté, renvoyé avec le jeton
public record UtilisateurDto(string Id, string Identifiant, string NomComplet, IList<string> Roles);

// Réponse de POST /api/v1/auth/login
public record LoginResponse(string AccessToken, string TokenType, string ExpiresAt, UtilisateurDto Utilisateur);

// Format UNIQUE des erreurs (page Conventions d'API, section 4)
public record DetailErreur(string Field, string Reason);

public record ErreurApi(string Code, string Message, string Timestamp, string Path, IList<DetailErreur> Details)
{
    public static ErreurApi Creer(string code, string message, string path, IList<DetailErreur>? details = null)
        => new(code, message, DateTime.Now.ToString("yyyy-MM-ddTHH:mm:ss"), path, details ?? new List<DetailErreur>());
}