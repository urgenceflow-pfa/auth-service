using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;

namespace AuthService.Data;

// Remplit la base au démarrage : les 5 rôles du DSFD + un compte de démo par rôle.
public static class DbSeeder
{
    public static readonly string[] Roles =
    {
        "AGENT_ACCUEIL", "INFIRMIER", "MEDECIN", "CHEF_SERVICE", "ADMINISTRATEUR"
    };

    // Mot de passe FICTIF, pour la démo seulement (dépôt public)
    private const string MotDePasseDemo = "Demo_2026!";

    public static async Task SeedAsync(IServiceProvider services, bool avecComptesDemo)
    {
        using var scope = services.CreateScope();

        // Applique les migrations (crée les tables si besoin)
        var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
        await db.Database.MigrateAsync();

        // 1. Les 5 rôles
        var roleManager = scope.ServiceProvider.GetRequiredService<RoleManager<IdentityRole>>();
        foreach (var role in Roles)
        {
            if (!await roleManager.RoleExistsAsync(role))
                await roleManager.CreateAsync(new IdentityRole(role));
        }

        if (!avecComptesDemo) return;

        // 2. Un compte de démo par rôle
        var userManager = scope.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>();
        var comptes = new (string Identifiant, string Nom, string Role)[]
        {
            ("accueil.demo",  "Agent d'accueil (démo)",   "AGENT_ACCUEIL"),
            ("infirmier.demo","Infirmier (démo)",         "INFIRMIER"),
            ("medecin.demo",  "Médecin (démo)",           "MEDECIN"),
            ("chef.demo",     "Chef de service (démo)",   "CHEF_SERVICE"),
            ("admin.demo",    "Administrateur (démo)",    "ADMINISTRATEUR"),
        };

        foreach (var (identifiant, nom, role) in comptes)
        {
            if (await userManager.FindByNameAsync(identifiant) is not null) continue;

            var user = new ApplicationUser
            {
                UserName = identifiant,
                Email = $"{identifiant}@urgenceflow.local",
                EmailConfirmed = true,
                NomComplet = nom
            };

            var resultat = await userManager.CreateAsync(user, MotDePasseDemo);
            if (!resultat.Succeeded)
                throw new InvalidOperationException(
                    "Compte de démo non créé : " + string.Join(", ", resultat.Errors.Select(e => e.Description)));

            await userManager.AddToRoleAsync(user, role);
        }
    }
}