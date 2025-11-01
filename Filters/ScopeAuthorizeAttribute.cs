using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Filters;
using System.IdentityModel.Tokens.Jwt;

namespace CustomizeFilter.Filters
{
    public class ScopeAuthorizeAttribute : Attribute, IAuthorizationFilter
    {
        private readonly string[] _requiredScopes;

        public ScopeAuthorizeAttribute(params string[] scopes)
        {
            _requiredScopes = scopes;
        }
        public void OnAuthorization(AuthorizationFilterContext context)
        {
            if (Environment.GetEnvironmentVariable("ASPNETCORE_ENVIRONMENT") == "Development")
            {
                return;
            }
            var authHeader = context.HttpContext.Request.Headers["Authorization"].FirstOrDefault();

            if (string.IsNullOrEmpty(authHeader) || !authHeader.StartsWith("Bearer "))
            {
                context.Result = new UnauthorizedResult();
                return;
            }
            var token = authHeader.Substring("Bearer ".Length).Trim();
            try
            {
                var handler = new JwtSecurityTokenHandler();
                var jwtToken = handler.ReadJwtToken(token);

                // گرفتن claim مربوط به scope
                var scopeClaim = jwtToken.Claims.FirstOrDefault(c => c.Type == "scope")?.Value;

                if (scopeClaim == null)
                {
                    context.Result = new ForbidResult();
                    return;
                }

                var scopesInToken = scopeClaim.Split(' ', StringSplitOptions.RemoveEmptyEntries);

                bool hasRequiredScope = _requiredScopes.Any(rs => scopesInToken.Contains(rs));

                if (!hasRequiredScope)
                {
                    context.Result = new ForbidResult();
                    return;
                }
            }
            catch (Exception)
            {
                context.Result = new UnauthorizedResult();
            }
        }
    }
}
