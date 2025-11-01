using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Filters;
using System.IdentityModel.Tokens.Jwt;

namespace CustomizeFilter.Filters
{
    public class RoleAuthorizeAttribute : Attribute, IAsyncAuthorizationFilter
    {
        private readonly string[] _requiredRoles;
        public RoleAuthorizeAttribute(params string[] requiredRoles)
        {
                _requiredRoles = requiredRoles; 
        }
        public  async Task OnAuthorizationAsync(AuthorizationFilterContext context)
        {
            if (Environment.GetEnvironmentVariable("ASPNETCORE_ENVIRONMENT") == "Development")
            {
                return;
            }
            var token =await context.HttpContext.GetTokenAsync("access_token");
            if (token == null || string.IsNullOrEmpty(token)) {
                context.Result=new UnauthorizedResult();    
                return;
            }
            try
            {
                var handler = new JwtSecurityTokenHandler();
                var jwtToken = handler.ReadJwtToken(token);
                var roles = jwtToken.Claims.FirstOrDefault(x => x.Type == "role")?.Value;
                if (roles==null)
                {
                    context.Result = new ForbidResult();
                    return;
                }
                var roleintoken = roles.Split(' ', StringSplitOptions.RemoveEmptyEntries);
                if (roleintoken == null)
                {
                    context.Result = new ForbidResult();
                    return;
                }
                if(!_requiredRoles.Any(x=> roleintoken.Contains(x)))
                {
                    context.Result = new ForbidResult();
                    return;
                }

            }
            catch (Exception ex)
            {
                context.Result = new UnauthorizedResult();
            }
            throw new NotImplementedException();
        }

 
    }
}
