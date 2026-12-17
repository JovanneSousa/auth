using System;
using System.Collections.Generic;
using System.Text;

namespace Identix.Domain.Extensions
{
    public class AppTokenSettings
    {
        public int AccessTokenExpirationMinutes { get; set; } = 15;
        public int IdentityTokenExpirationMinutes { get; set; } = 15;
        public int RefreshTokenExpiration { get; set; } = 7;
    }
}
