using Identix.Domain.Models;
using Identix.Domain.ViewModel;

namespace Identix.Infra.Interfaces;

/// <summary>
/// Interface que define as operações de negócio para autenticação e gestão de usuários.
/// </summary>
public interface IAuthService
{
    /// <summary>
    /// Realiza a reemissão do jwt e rotação do refreshToken com base em um refreshToken válido.
    /// </summary>
    Task<LoginResponseViewModel?> RefreshToken(RefreshTokenRequestViewModel request);

    /// <summary>
    /// Realiza o cadastro de um novo usuário, validando se já existe e integrando com outros sistemas.
    /// </summary>
    Task<string?> AdicionarUsuarioAsync(RegisterUserViewModel registerUser, bool isAdminRegistration = false);

    /// <summary>
    /// Remove um usuário da base de dados.
    /// </summary>
    Task<bool> RemoverUsuarioAsync(string id);

    /// <summary>
    /// Atualiza os dados cadastrais (Nome) de um usuário existente.
    /// </summary>
    Task<bool> AtualizarUsuarioAsync(string id, UpdateUserViewModel model);

    /// <summary>
    /// Lista todos os usuários e seus vínculos com sistemas.
    /// </summary>
    Task<IEnumerable<AuthUserViewModel>> ListarAuthUser();

    /// <summary>
    /// Obtém os dados de um usuário pelo seu identificador único.
    /// </summary>
    Task<AuthUserViewModel?> ObterUsuarioPorId(string id);

    /// <summary>
    /// Valida credenciais, gera token JWT e verifica permissões de acesso ao sistema.
    /// </summary>
    Task<LoginResponseViewModel?> LogarUsuarioAsync(LoginUserViewModel loginUser);

    /// <summary>
    /// Gera um token de redefinição de senha e dispara o evento de e-mail.
    /// </summary>
    Task<bool> GerarTokenResetarSenha(ForgotPassViewModel data);

    /// <summary>
    /// Processa a alteração de senha utilizando o token de recuperação.
    /// </summary>
    Task<bool> RecuperarSenha(ResetPassViewModel data);
}
