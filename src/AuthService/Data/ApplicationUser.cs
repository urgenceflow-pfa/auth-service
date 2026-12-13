using Microsoft.AspNetCore.Identity;

namespace AuthService.Data;

// Un utilisateur d'UrgenceFlow : tout ce qu'Identity fournit déjà
// (identifiant, e-mail, mot de passe chiffré, blocage...) + nos champs.
public class ApplicationUser : IdentityUser
{
    // Nom affiché et mis dans le jeton JWT
    public string NomComplet { get; set; } = string.Empty;

    // RG29 : on ne supprime jamais un compte, on le désactive
    public bool EstActif { get; set; } = true;
}