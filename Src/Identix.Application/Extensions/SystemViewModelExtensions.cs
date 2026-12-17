using Identix.Domain.Entities;
using Identix.Domain.ViewModel;

namespace Identix.Application.Extensions
{
    public static class SystemViewModelExtensions
    {
        public static SystemEntity ToSystem(this SystemViewModel model)
        {
            return new SystemEntity 
            { 
                Id = model.Id, 
                Name = model.Name, 
                Url = model.Url 
            };
        }
    }
}
