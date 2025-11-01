using CustomizeFilter.Models;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Filters;

namespace CustomizeFilter.Filters
{
    public class CustomExceptionFilter : Attribute, IExceptionFilter
    {
        public void OnException(ExceptionContext context)
        {
            var error = new ErrorModel
                        (
                            500,
                            context.Exception.Message,
                            context.Exception.StackTrace?.ToString()
                        );

            context.Result = new JsonResult(error);
        }
    }
}
