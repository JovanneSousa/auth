using Identix.Domain.Entities;

namespace Identix.Infra.Interfaces;

public interface INotificador
{
    bool TemNotificacao();
    List<Notificacao> ObterNotificacoes();
    void Handle(string erro);
    T? Handle<T>(string notificacao);
}
