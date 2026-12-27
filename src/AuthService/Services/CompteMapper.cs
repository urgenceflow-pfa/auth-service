using AuthService.Data;
using AuthService.Models;
using Microsoft.AspNetCore.Identity;

namespace AuthService.Services;

// Converts an account from the database into the safe version sent to the front.
public class CompteMapper
{
    private readonly UserManager<ApplicationUser> _userManager;

    public CompteMapper(UserManager<ApplicationUser> userManager)
    {
        _userManager = userManager;
    }

    public async Task<CompteDto> VersCompteDto(ApplicationUser user)
    {
        var roles = await _userManager.GetRolesAsync(user);
        var estBloque = await _userManager.IsLockedOutAsync(user);

        return new CompteDto(
            user.Id,
            user.UserName!,
            user.NomComplet,
            roles,
            user.Email!,
            user.EstActif,
            estBloque
        );
    }
}
