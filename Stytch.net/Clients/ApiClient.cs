using System;
using System.Net.Http;
using System.Net.Http.Headers;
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

            var authValue = Convert.ToBase64String(Encoding.ASCII.GetBytes($"{config.ProjectId}:{config.ProjectSecret}"));
            _httpClient = CreateClient(config.HttpClient, config.Environment, authValue);
            _fraudClient = CreateClient(config.FraudHttpClient, config.FraudBaseUrl, authValue);
        }

        // A provided HttpClient is wrapped rather than configured, because it may be shared with
        // other Stytch clients or with the caller's own requests.
        private static HttpClient CreateClient(HttpClient provided, string baseUrl, string authValue)
        {
            HttpClient client;
            if (provided == null)
            {
                client = new HttpClient(new PathValidatingHandler(new HttpClientHandler()));
            }
            else
            {
                client = new HttpClient(new PathValidatingHandler(new HttpClientForwardingHandler(provided)))
                {
                    Timeout = Timeout.InfiniteTimeSpan
                };
            }

            client.BaseAddress = new Uri(baseUrl);
            client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Basic", authValue);
            client.DefaultRequestHeaders.UserAgent.ParseAdd($"stytch-dotnet/{SdkVersion}");
            return client;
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
