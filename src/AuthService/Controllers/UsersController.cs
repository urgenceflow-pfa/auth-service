using AuthService.Data;
using AuthService.Filters;
using AuthService.Models;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Authorization;
using AuthService.Services;
using System.ComponentModel.DataAnnotations;
using Microsoft.EntityFrameworkCore;

namespace AuthService.Controllers;

[ApiController]
[Route("api/v1/users")]
[Produces("application/json")] //ce controlleur reponds on  json 
[Authorize(Roles = "ADMINISTRATEUR")]
public class UsersController : ControllerBase
{
    private readonly UserManager<ApplicationUser> _userManager;
    private readonly RoleManager<IdentityRole> _roleManager; //checking  if the sppecific  role exist
    private readonly CompteMapper _compteMapper;

    public UsersController(UserManager<ApplicationUser> userManager, RoleManager<IdentityRole> roleManager, CompteMapper compteMapper) // we create compte  mapper receive an ApplicationUser and buid a comptDTO
    {
        _userManager = userManager;
        _compteMapper = compteMapper;
        _roleManager = roleManager;

    }

    //POST /users/{id}/desactiver
    [HttpPost("{id}/desactiver")]
    [CompteExisteFilter]
    public async Task<IActionResult> Desactiver(string id) //prend  id  en  param  et retunr type de retour Task  c comme await asyn c'est pour attendre la reponse  quelle  arive  
    {
        var user = (ApplicationUser)HttpContext.Items["compte"]!; // le compte trouvé par le filtre

        user.EstActif = false;
        var resultat = await _userManager.UpdateAsync(user);
        if (!resultat.Succeeded)
        {
            return StatusCode(500, ErreurApi.Creer( //if  the save to db saves failed 
                "MISE_A_JOUR_ECHOUEE",
                "Le compte n'a pas pu être désactivé.",
                Request.Path));
        }
        return Ok(await _compteMapper.VersCompteDto(user));
    }

    //POST /users/{id}/activer
    [HttpPost("{id}/activer")]
    [CompteExisteFilter]
    public async Task<IActionResult> Activer(string id)
    {
        var user = (ApplicationUser)HttpContext.Items["compte"]!; // le compte trouvé par le filtre

        user.EstActif = true;
        var resultat = await _userManager.UpdateAsync(user);

        if (!resultat.Succeeded)
        {
            return StatusCode(500, ErreurApi.Creer(
                "MISE_A_JOUR_ECHOUEE",
                "Le compte n'a pas pu être activé.",
                Request.Path));
        }

        return Ok(await _compteMapper.VersCompteDto(user));
    }

    //POST /users/{id}/debloquer
    [HttpPost("{id}/debloquer")]
    [CompteExisteFilter]
    public async Task<IActionResult> Debloquer(string id)
    {
        var user = (ApplicationUser)HttpContext.Items["compte"]!; // le compte trouvé par le filtre

        // 1. enlève la date de fin de blocage
        var resultat = await _userManager.SetLockoutEndDateAsync(user, null);

        // 2. remet le compteur de mots de passe faux à 0
        if (resultat.Succeeded)
        {
            resultat = await _userManager.ResetAccessFailedCountAsync(user);
        }

        if (!resultat.Succeeded)
        {
            return StatusCode(500, ErreurApi.Creer(
                "MISE_A_JOUR_ECHOUEE",
                "Le compte n'a pas pu être débloqué.",
                Request.Path));
        }

        return Ok(await _compteMapper.VersCompteDto(user));
    }

    //PUT /users/{id} (change the full name)
    [HttpPut("{id}")]
    [CompteExisteFilter]
    public async Task<IActionResult> Modifier(string id, ModifierCompteDto dto)
    {
        var user = (ApplicationUser)HttpContext.Items["compte"]!; // le compte trouvé par le filtre

        user.NomComplet = dto.NomComplet.Trim();
        var resultat = await _userManager.UpdateAsync(user);

        if (!resultat.Succeeded)
        {
            return StatusCode(500, ErreurApi.Creer(
                "MISE_A_JOUR_ECHOUEE",
                "Le compte n'a pas pu être modifié.",
                Request.Path));
        }

        return Ok(await _compteMapper.VersCompteDto(user));
    }

    //PUT /users/{id}/roles (replace the roles)
    [HttpPut("{id}/roles")]
    [CompteExisteFilter]
    public async Task<IActionResult> ModifierRoles(string id, ModifierRolesDto dto)
    {
        var user = (ApplicationUser)HttpContext.Items["compte"]!; // le compte trouvé par le filtre

        // 1. vérifie que chaque rôle demandé existe
        foreach (var role in dto.Roles)
        {
            if (!await _roleManager.RoleExistsAsync(role))
            {
                return BadRequest(ErreurApi.Creer(
                    "VALIDATION_ECHOUEE",
                    $"Le rôle '{role}' n'existe pas.",
                    Request.Path));
            }
        }

        // 2. compare les rôles actuels avec les rôles demandés
        var rolesActuels = await _userManager.GetRolesAsync(user);
        var aAjouter = dto.Roles.Except(rolesActuels, StringComparer.OrdinalIgnoreCase);
        var aRetirer = rolesActuels.Except(dto.Roles, StringComparer.OrdinalIgnoreCase);

        // 3. ajoute les nouveaux, puis retire les anciens
        var resultat = await _userManager.AddToRolesAsync(user, aAjouter);

        if (resultat.Succeeded)
        {
            resultat = await _userManager.RemoveFromRolesAsync(user, aRetirer);
        }

        if (!resultat.Succeeded)
        {
            return StatusCode(500, ErreurApi.Creer(
                "MISE_A_JOUR_ECHOUEE",
                "Les rôles n'ont pas pu être modifiés.",
                Request.Path));
        }

        return Ok(await _compteMapper.VersCompteDto(user));
    }

    //POST /users (create an account)
    [HttpPost]
    public async Task<IActionResult> Creer(CreerCompteDto dto)
    {
        // 1. l'identifiant et l'email doivent être libres
        if (await _userManager.FindByNameAsync(dto.Identifiant) is not null)
        {
            return Conflict(ErreurApi.Creer(
                "IDENTIFIANT_DEJA_UTILISE",
                "Cet identifiant est déjà utilisé.",
                Request.Path));
        }

        if (await _userManager.FindByEmailAsync(dto.Email) is not null)
        {
            return Conflict(ErreurApi.Creer(
                "EMAIL_DEJA_UTILISE",
                "Cet email est déjà utilisé.",
                Request.Path));
        }

        // 2. chaque rôle doit exister
        foreach (var role in dto.Roles)
        {
            if (!await _roleManager.RoleExistsAsync(role))
            {
                return BadRequest(ErreurApi.Creer(
                    "VALIDATION_ECHOUEE",
                    $"Le rôle '{role}' n'existe pas.",
                    Request.Path));
            }
        }

        // 3. crée le compte (Identity hache le mot de passe)
        var user = new ApplicationUser
        {
            UserName = dto.Identifiant,
            Email = dto.Email,
            NomComplet = dto.NomComplet.Trim()
        };

        var resultat = await _userManager.CreateAsync(user, dto.MotDePasse);

        if (!resultat.Succeeded)
        {
            return BadRequest(ErreurApi.Creer(
                "VALIDATION_ECHOUEE",
                string.Join(" ", resultat.Errors.Select(e => e.Description)),
                Request.Path));
        }

        // 4. donne les rôles
        var ajoutRoles = await _userManager.AddToRolesAsync(
            user, dto.Roles.Distinct(StringComparer.OrdinalIgnoreCase));

        if (!ajoutRoles.Succeeded)
        {
            return StatusCode(500, ErreurApi.Creer(
                "ROLES_NON_ATTRIBUES",
                "Le compte est créé, mais sans ses rôles.",
                Request.Path));
        }

        return StatusCode(201, await _compteMapper.VersCompteDto(user));
    }

    //GET /users (list the accounts, page by page)
    [HttpGet]
    public async Task<IActionResult> Lister(
        [FromQuery, Range(1, 1000000)] int page = 1,
        [FromQuery, Range(1, 100)] int limit = 20)
    {
        // 1. compte tous les comptes
        var total = await _userManager.Users.CountAsync();

        // 2. lit seulement la page demandée
        var users = await _userManager.Users
            .OrderBy(u => u.UserName)
            .Skip((page - 1) * limit)
            .Take(limit)
            .ToListAsync();

        // 3. convertit chaque compte en CompteDto
        var items = new List<CompteDto>();
        foreach (var user in users)
        {
            items.Add(await _compteMapper.VersCompteDto(user));
        }

        var totalPages = (int)Math.Ceiling(total / (double)limit);

        return Ok(new PageDto<CompteDto>(items, page, limit, total, totalPages));
    }
}