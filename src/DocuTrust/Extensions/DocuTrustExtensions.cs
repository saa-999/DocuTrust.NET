using Microsoft.Extensions.DependencyInjection;
using DocuTrust.Core.Abstractions;
using DocuTrust.Core.Models;
using DocuTrust.Core.Services;

namespace DocuTrust.Extensions;

/// <summary>
/// Registers DocuTrust services with an <see cref="IServiceCollection"/>.
/// </summary>
public static class DocuTrustExtensions
{
    /// <summary>
    /// Registers <see cref="IDocuTrustFileValidator"/>, which checks file types, with a scoped lifetime and
    /// <see cref="IDocuTrustContentScanner"/>, which looks inside files, as a singleton with the default limits.
    /// </summary>
    /// <param name="services">The service collection to add to.</param>
    /// <returns>The same <paramref name="services"/> instance, for chaining.</returns>
    /// <example>
    /// <code>
    /// var builder = WebApplication.CreateBuilder(args);
    /// builder.Services.AddDocuTrust();
    /// </code>
    /// </example>
    public static IServiceCollection AddDocuTrust(this IServiceCollection services) => services.AddDocuTrust(static _ => { });

    /// <summary>
    /// Registers the same services as <see cref="AddDocuTrust(IServiceCollection)"/>, with content-scanning limits of
    /// your own.
    /// </summary>
    /// <param name="services">The service collection to add to.</param>
    /// <param name="configure">Changes the default limits. It runs once, during this call.</param>
    /// <returns>The same <paramref name="services"/> instance, for chaining.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="configure"/> is null.</exception>
    /// <example>
    /// <code>
    /// builder.Services.AddDocuTrust(options => options.MaxFileSizeBytes = 10 * 1024 * 1024);
    /// </code>
    /// </example>
    public static IServiceCollection AddDocuTrust(this IServiceCollection services, Action<DocuTrustScanOptions> configure)
    {
        ArgumentNullException.ThrowIfNull(configure);
        var options = new DocuTrustScanOptions();
        configure(options);

        services.AddScoped<IDocuTrustFileValidator, DocuTrustFileScanner>();
        services.AddSingleton<IDocuTrustContentScanner>(new DocuTrustContentScanner(options));
        return services;
    }
}
