using AuthService.Data;
using AuthService.Models;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Filters;

namespace AuthService.Filters;

public class CompteExisteFilter : Attribute, IAsyncActionFilter
{
    public async Task OnActionExecutionAsync(ActionExecutingContext context, ActionExecutionDelegate next)
    {
        // demande le UserManager à ASP.NET
        var userManager = context.HttpContext.RequestServices
            .GetRequiredService<UserManager<ApplicationUser>>();

        var id = (string)context.ActionArguments["id"]!; // get the id from the request
        var user = await userManager.FindByIdAsync(id);  // find the account with this id

        if (user is null)
        {
            context.Result = new NotFoundObjectResult(ErreurApi.Creer(
                "UTILISATEUR_INTROUVABLE",
                "Aucun compte trouvé avec cet identifiant.",
                context.HttpContext.Request.Path));
            return;                                  // la méthode ne s'exécute pas
        }

        context.HttpContext.Items["compte"] = user;  // garde le compte pour la méthode
        await next();                                // lance la méthode
    }
}