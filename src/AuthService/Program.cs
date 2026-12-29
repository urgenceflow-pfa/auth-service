using System.Security.Claims;
using System.Text;
using AuthService.Data;
using AuthService.Models;
using AuthService.Services;
using DotNetEnv;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Microsoft.IdentityModel.Tokens;
using Microsoft.OpenApi.Models;

// 1. Charger le fichier .env (secrets locaux, jamais envoyés sur GitHub)
Env.NoClobber().TraversePath().Load();

var builder = WebApplication.CreateBuilder(args);

var connectionString = builder.Configuration.GetConnectionString("AuthDb")
    ?? throw new InvalidOperationException("ConnectionStrings__AuthDb manquant dans le fichier .env");
var jwtKey = builder.Configuration["Jwt:Key"]
    ?? throw new InvalidOperationException("Jwt__Key manquant dans le fichier .env");

// 2. Base SQL Server
builder.Services.AddDbContext<AppDbContext>(options => options.UseSqlServer(connectionString));

// 3. Identity : utilisateurs + rôles
builder.Services
    .AddIdentityCore<ApplicationUser>(options =>
    {
        options.Password.RequiredLength = 8;
        options.User.RequireUniqueEmail = true;

        // US22 : 3 échecs → compte bloqué 15 minutes
        options.Lockout.MaxFailedAccessAttempts = 3;
        options.Lockout.DefaultLockoutTimeSpan = TimeSpan.FromMinutes(15);
        options.Lockout.AllowedForNewUsers = true;
    })
    .AddRoles<IdentityRole>()
    .AddEntityFrameworkStores<AppDbContext>();

// 4. JWT : fabrication et vérification des jetons
builder.Services.AddScoped<JwtTokenService>();
builder.Services.AddScoped<CompteMapper>();
builder.Services
    .AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
    .AddJwtBearer(options =>
    {
        options.Events = new JwtBearerEvents
        {
            // Déconnexion (cas 1.4) : un jeton dont le "stamp" ne correspond plus à la base est refusé
            OnTokenValidated = async context =>
            {
                var userManager = context.HttpContext.RequestServices
                    .GetRequiredService<UserManager<ApplicationUser>>();

                var id = context.Principal?.FindFirstValue(ClaimTypes.NameIdentifier)
                         ?? context.Principal?.FindFirstValue("sub");
                var stamp = context.Principal?.FindFirstValue("stamp");

                var user = id is null ? null : await userManager.FindByIdAsync(id);

                if (user is null || !user.EstActif || stamp != user.SecurityStamp)
                    context.Fail("Jeton révoqué ou compte inactif.");
            },

            // 401 au format unique des Conventions d'API
            OnChallenge = async context =>
            {
                context.HandleResponse();
                context.Response.StatusCode = StatusCodes.Status401Unauthorized;
                await context.Response.WriteAsJsonAsync(ErreurApi.Creer(
                    "NON_AUTHENTIFIE",
                    "Jeton absent, invalide ou expiré. Connectez-vous.",
                    context.Request.Path));
            }
        };

        options.TokenValidationParameters = new TokenValidationParameters
        {
            ValidateIssuer = true,
            ValidIssuer = builder.Configuration["Jwt:Issuer"],
            ValidateAudience = true,
            ValidAudience = builder.Configuration["Jwt:Audience"],
            ValidateIssuerSigningKey = true,
            IssuerSigningKey = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(jwtKey)),
            ValidateLifetime = true,
            ClockSkew = TimeSpan.FromMinutes(1)
        };
    });
builder.Services.AddAuthorization();

// 5. Contrôleurs + erreurs 400 au format unique de l'équipe
builder.Services.AddControllers()
    .ConfigureApiBehaviorOptions(options =>
    {
        options.InvalidModelStateResponseFactory = context =>
        {
            var details = context.ModelState
                .Where(e => e.Value!.Errors.Count > 0)
                                .Select(e => new DetailErreur(
                    System.Text.Json.JsonNamingPolicy.CamelCase.ConvertName(e.Key),
                    e.Value!.Errors[0].ErrorMessage))
                .ToList();
            return new BadRequestObjectResult(ErreurApi.Creer(
                "VALIDATION_ECHOUEE", "Les données envoyées sont invalides.",
                context.HttpContext.Request.Path, details));
        };
    });

// 6. Swagger avec le bouton « Authorize » (BearerAuth)
builder.Services.AddEndpointsApiExplorer();
builder.Services.AddSwaggerGen(c =>
{
    c.SwaggerDoc("v1", new OpenApiInfo { Title = "UrgenceFlow — Auth", Version = "v1" });
    c.AddSecurityDefinition("BearerAuth", new OpenApiSecurityScheme
    {
        Type = SecuritySchemeType.Http,
        Scheme = "bearer",
        BearerFormat = "JWT",
        Description = "Collez le jeton reçu de /api/v1/auth/login (sans le mot Bearer)."
    });
    c.AddSecurityRequirement(new OpenApiSecurityRequirement
    {
        {
            new OpenApiSecurityScheme
            {
                Reference = new OpenApiReference { Type = ReferenceType.SecurityScheme, Id = "BearerAuth" }
            },
            Array.Empty<string>()
        }
    });
});

var app = builder.Build();

// 7. Rôles + comptes de démo (comptes de démo seulement en développement)
await DbSeeder.SeedAsync(app.Services, avecComptesDemo: app.Environment.IsDevelopment());

if (app.Environment.IsDevelopment())
{
    app.UseSwagger();
    app.UseSwaggerUI();
}


app.UseHttpsRedirection();
app.UseAuthentication();
app.UseAuthorization();
app.MapControllers();

app.Run();

// Permet aux tests (WebApplicationFactory) de démarrer l'API
public partial class Program { }