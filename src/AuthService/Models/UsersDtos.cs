using System.ComponentModel.DataAnnotations;

namespace AuthService.Models;

public record CompteDto(string Id, string Identifiant, string NomComplet, IList<string> Roles, string Email, bool EstActif, bool EstBloque);
public record ModifierCompteDto([Required] string NomComplet);  // record  replace a class and  it tells c# that this class holds data the main  advantage  of is writing less code  
                                                                /*
                                                                if we use class the code  will  look  like that 
                                                                public class ModifierCompteDto
                                                                {
                                                                [Required]
                                                                public string NomComplet { get; set; } = "";
                                                                }
                                                                */
public record CreerCompteDto(
    [Required] string Identifiant,
    [Required, EmailAddress] string Email,
    [Required] string NomComplet,
    [Required] string MotDePasse,
    [Required, MinLength(1)] IList<string> Roles);
public record ModifierRolesDto([Required, MinLength(1)] IList<string> Roles);
public record PageDto<T>(IList<T> Items, int Page, int Limit, int TotalItems, int TotalPages);
