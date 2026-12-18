using Identix.Domain.Entities;
using Identix.Domain.ViewModel;
using Identix.Infra.Interfaces;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.ModelBinding;

namespace Identix.API.Controllers;

[ApiController]
public abstract class ApiController : ControllerBase
{
    protected readonly INotificador _notificador;

    protected ApiController(INotificador notificador)
    {
        _notificador = notificador;
    }

    protected bool OperacaoValida()
    {
        return !_notificador.TemNotificacao();
    }

    protected ActionResult CustomResponse(object? result = null)
    {
        if (OperacaoValida())
        {
            return Ok(new
            {
                success = true,
                data = result
            });
        }

        return BadRequest(new
        {
            success = false,
            errors = _notificador.ObterNotificacoes().Select(n => n.Mensagem)
        });
    }

    protected ActionResult CustomResponse(ModelStateDictionary modelState)
    {
        if (!modelState.IsValid) NotificarErroModelInvalida(modelState);
        return CustomResponse();
    }

    protected void NotificarErroModelInvalida(ModelStateDictionary modelState)
    {
        var erros = modelState.Values.SelectMany(e => e.Errors);
        foreach (var erro in erros)
        {
            var errorMsg = erro.Exception == null
                ? erro.ErrorMessage
                : "Formato de entrada inválido.";
            NotificarErro(errorMsg);
        }
    }

    private void NotificarErro(string mensagem)
    {
        _notificador.Handle(mensagem);
    }
}
