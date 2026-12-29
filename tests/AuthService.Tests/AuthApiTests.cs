using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using AuthService.Data;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;

namespace AuthService.Tests;

// Lance l'API en mémoire, sur une base de TEST effacée à chaque lancement
public class AuthApiFactory : WebApplicationFactory<Program>
{
    public AuthApiFactory()
    {
        // On lit le .env, puis on remplace le nom de la base par une base de test
        DotNetEnv.Env.TraversePath().Load();
        var chaineTests = Environment.GetEnvironmentVariable("ConnectionStrings__AuthDb")!
            .Replace("Database=urgenceflow_auth;", "Database=urgenceflow_auth_tests;");
        Environment.SetEnvironmentVariable("ConnectionStrings__AuthDb", chaineTests);

        // Base de test toute neuve (les comptes de démo seront recréés au démarrage)
        var options = new DbContextOptionsBuilder<AppDbContext>().UseSqlServer(chaineTests).Options;
        using var db = new AppDbContext(options);
        db.Database.EnsureDeleted();
    }

    protected override void ConfigureWebHost(IWebHostBuilder builder)
        => builder.UseEnvironment("Development");   // pour avoir les comptes de démo
}

public class AuthApiTests : IClassFixture<AuthApiFactory>
{
    private const string MotDePasseDemo = "Demo_2026!";
    private readonly HttpClient _client;

    public AuthApiTests(AuthApiFactory factory) => _client = factory.CreateClient();

    // ---------- Connexion ----------

    [Fact]
    public async Task Login_BonMotDePasse_Renvoie200EtUnJeton()
    {
        var reponse = await Login("medecin.demo", MotDePasseDemo);

        Assert.Equal(HttpStatusCode.OK, reponse.StatusCode);
        var json = await reponse.Content.ReadFromJsonAsync<JsonElement>();
        Assert.False(string.IsNullOrEmpty(json.GetProperty("accessToken").GetString()));
        Assert.Equal("MEDECIN", json.GetProperty("utilisateur").GetProperty("roles")[0].GetString());
    }

    [Fact]
    public async Task Login_MauvaisMotDePasse_Renvoie401()
    {
        var reponse = await Login("medecin.demo", "Faux_2026!");

        Assert.Equal(HttpStatusCode.Unauthorized, reponse.StatusCode);
        var json = await reponse.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal("IDENTIFIANTS_INVALIDES", json.GetProperty("code").GetString());
    }

    [Fact]
    public async Task Login_TroisEchecs_BloqueLeCompte()
    {
        // 2 échecs : 401
        Assert.Equal(HttpStatusCode.Unauthorized, (await Login("chef.demo", "Faux_2026!")).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await Login("chef.demo", "Faux_2026!")).StatusCode);

        // 3e échec : bloqué (423)
        Assert.Equal(HttpStatusCode.Locked, (await Login("chef.demo", "Faux_2026!")).StatusCode);

        // Même avec le bon mot de passe : toujours bloqué
        var reponse = await Login("chef.demo", MotDePasseDemo);
        Assert.Equal(HttpStatusCode.Locked, reponse.StatusCode);
        var json = await reponse.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal("COMPTE_BLOQUE", json.GetProperty("code").GetString());
    }

    // ---------- /me ----------

    [Fact]
    public async Task Me_SansJeton_Renvoie401()
    {
        var reponse = await _client.GetAsync("/api/v1/auth/me");

        Assert.Equal(HttpStatusCode.Unauthorized, reponse.StatusCode);
    }

    [Fact]
    public async Task Me_AvecJeton_RenvoieLeCompte()
    {
        var jeton = await Jeton("admin.demo");

        var reponse = await AvecJeton(HttpMethod.Get, "/api/v1/auth/me", jeton);

        Assert.Equal(HttpStatusCode.OK, reponse.StatusCode);
        var json = await reponse.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal("admin.demo", json.GetProperty("identifiant").GetString());
    }

    // ---------- Déconnexion ----------

    [Fact]
    public async Task Logout_InvalideLeJeton()
    {
        var jeton = await Jeton("accueil.demo");
        Assert.Equal(HttpStatusCode.OK, (await AvecJeton(HttpMethod.Get, "/api/v1/auth/me", jeton)).StatusCode);

        var logout = await AvecJeton(HttpMethod.Post, "/api/v1/auth/logout", jeton);
        Assert.Equal(HttpStatusCode.NoContent, logout.StatusCode);

        // Le même jeton ne marche plus
        Assert.Equal(HttpStatusCode.Unauthorized, (await AvecJeton(HttpMethod.Get, "/api/v1/auth/me", jeton)).StatusCode);
    }

    // ---------- Changement de mot de passe ----------

    [Fact]
    public async Task ChangePassword_ConfirmationDifferente_Renvoie400()
    {
        var jeton = await Jeton("infirmier.demo");
        var corps = new { ancienMotDePasse = MotDePasseDemo, nouveauMotDePasse = "Nouveau_2026!", confirmationMotDePasse = "Autre_2026!" };

        var reponse = await AvecJeton(HttpMethod.Post, "/api/v1/auth/change-password", jeton, corps);

        Assert.Equal(HttpStatusCode.BadRequest, reponse.StatusCode);
    }

    // ---------- Petites méthodes d'aide ----------

    private Task<HttpResponseMessage> Login(string identifiant, string motDePasse)
        => _client.PostAsJsonAsync("/api/v1/auth/login", new { identifiant, motDePasse });

    private async Task<string> Jeton(string identifiant)
    {
        var reponse = await Login(identifiant, MotDePasseDemo);
        reponse.EnsureSuccessStatusCode();
        var json = await reponse.Content.ReadFromJsonAsync<JsonElement>();
        return json.GetProperty("accessToken").GetString()!;
    }

    private Task<HttpResponseMessage> AvecJeton(HttpMethod methode, string url, string jeton, object? corps = null)
    {
        var requete = new HttpRequestMessage(methode, url);
        requete.Headers.Authorization = new AuthenticationHeaderValue("Bearer", jeton);
        if (corps is not null) requete.Content = JsonContent.Create(corps);
        return _client.SendAsync(requete);
    }
}