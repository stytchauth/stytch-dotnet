using System;
using System.Linq;
using System.Net.Http;
using System.Reflection;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Newtonsoft.Json;
using Stytch.net.Models;

namespace Stytch.net.Clients
{
    public class ClientConfig
    {
        public string ProjectId { get; set; }
        public string ProjectSecret { get; set; }
        public string Environment { get; set; }
        public string CustomBaseUrl { get; set; }
        public string FraudBaseUrl { get; set; } = "https://telemetry.stytch.com";
        public int Timeout { get; set; } = 10 * 60 * 1000; // Default timeout (10 minutes)
        public HttpClient HttpClient { get; set; }
        public HttpClient FraudHttpClient { get; set; }
        internal string JwksUri { get; set; }
    }

    public class BaseClient : IDisposable
    {
        protected readonly HttpClient _httpClient;
        protected readonly HttpClient _fraudClient;
        protected readonly ClientConfig _config;
        protected static readonly string SdkVersion = GetSdkVersion();
        private bool _disposed = false;

        public BaseClient(ClientConfig config)
        {
            _config = config;

            // If CustomBaseUrl is provided, it will take precedence over Environment.
            // Otherwise, the URL is determined based on the Environment or ProjectId.
            if (!string.IsNullOrEmpty(config.CustomBaseUrl))
            {
                config.Environment = config.CustomBaseUrl;
            }

            if (string.IsNullOrEmpty(config.Environment))
            {
                if (config.ProjectId.StartsWith("project-live-"))
                {
                    config.Environment = "https://api.stytch.com";
                }
                else
                {
                    config.Environment = "https://test.stytch.com";
                }
            }

            var httpClient = ConfigureHttpClient(config.HttpClient, config.Environment);
            var fraudClient = ConfigureHttpClient(config.FraudHttpClient, config.FraudBaseUrl);

            var authValue = Convert.ToBase64String(Encoding.ASCII.GetBytes($"{config.ProjectId}:{config.ProjectSecret}"));
            AddDefaultHeaders(httpClient, authValue);
            AddDefaultHeaders(fraudClient, authValue);

            _httpClient = WithPathValidation(httpClient, config.HttpClient == null);
            _fraudClient = WithPathValidation(fraudClient, config.FraudHttpClient == null);
        }

        private static HttpClient ConfigureHttpClient(HttpClient provided, string baseUrl)
        {
            if (provided == null)
            {
                return new HttpClient(new PathValidatingHandler(new HttpClientHandler())) { BaseAddress = new Uri(baseUrl) };
            }

            // Only set BaseAddress if not already set
            if (provided.BaseAddress == null)
            {
                provided.BaseAddress = new Uri(baseUrl);
            }
            return provided;
        }

        private static void AddDefaultHeaders(HttpClient client, string authValue)
        {
            // Only set authorization header if not already set (to avoid overriding custom configuration)
            if (client.DefaultRequestHeaders.Authorization == null)
            {
                client.DefaultRequestHeaders.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Basic", authValue);
            }

            // Only set User-Agent header if not already set
            if (!client.DefaultRequestHeaders.UserAgent.Any())
            {
                client.DefaultRequestHeaders.UserAgent.ParseAdd($"stytch-dotnet/{SdkVersion}");
            }
        }

        private static HttpClient WithPathValidation(HttpClient client, bool owned)
        {
            if (owned)
            {
                return client;
            }

            var handler = new PathValidatingHandler(new HttpClientForwardingHandler(client));
            return new HttpClient(handler) { BaseAddress = client.BaseAddress, Timeout = Timeout.InfiniteTimeSpan };
        }

        private static string GetSdkVersion()
        {
            // Retrieve the SDK version from the assembly
            var version = Assembly.GetExecutingAssembly().GetName().Version;
            return version?.ToString() ?? "1.0.0";
        }

        protected virtual void Dispose(bool disposing)
        {
            if (!_disposed)
            {
                if (disposing)
                {
                    // Provided clients are wrapped, not owned, so disposing these leaves them usable.
                    _httpClient?.Dispose();
                    _fraudClient?.Dispose();
                }

                _disposed = true;
            }
        }

        public void Dispose()
        {
            Dispose(true);
            GC.SuppressFinalize(this);
        }
    }
}
