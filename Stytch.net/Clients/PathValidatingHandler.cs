using System;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;

namespace Stytch.net.Clients
{
    internal class PathValidatingHandler : DelegatingHandler
    {
        private const int MaxDecodeLayers = 5;
        private static readonly char[] SegmentDelimiters = { '/', '\\', '?', '#' };

        public PathValidatingHandler(HttpMessageHandler innerHandler) : base(innerHandler)
        {
        }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            if (request.RequestUri != null)
            {
                // OriginalString still holds dot segments that Uri has already removed.
                ValidatePath(ExtractPath(request.RequestUri.OriginalString));
            }

            return base.SendAsync(request, cancellationToken);
        }

        internal static string ExtractPath(string uri)
        {
            var path = uri;
            var schemeEnd = path.IndexOf("://", StringComparison.Ordinal);
            if (schemeEnd >= 0)
            {
                var pathStart = path.IndexOf('/', schemeEnd + 3);
                path = pathStart >= 0 ? path.Substring(pathStart) : string.Empty;
            }

            var queryStart = path.IndexOf('?');
            return queryStart >= 0 ? path.Substring(0, queryStart) : path;
        }

        internal static void ValidatePath(string path)
        {
            if (path.IndexOf('\\') >= 0 || path.IndexOf('#') >= 0)
            {
                throw InvalidPath(path);
            }

            foreach (var segment in path.Split('/'))
            {
                ValidateSegment(path, segment);
            }
        }

        private static void ValidateSegment(string path, string segment)
        {
            var layer = segment;
            for (var i = 0; i < MaxDecodeLayers; i++)
            {
                if (layer == "." || layer == ".." || layer.IndexOfAny(SegmentDelimiters) >= 0)
                {
                    throw InvalidPath(path);
                }

                var decoded = Uri.UnescapeDataString(layer);
                if (decoded == layer)
                {
                    return;
                }

                layer = decoded;
            }

            throw InvalidPath(path);
        }

        private static ArgumentException InvalidPath(string path)
        {
            return new ArgumentException($"Invalid request path: {path}");
        }
    }

    internal class HttpClientForwardingHandler : HttpMessageHandler
    {
        private readonly HttpClient _client;

        public HttpClientForwardingHandler(HttpClient client)
        {
            _client = client;
        }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            // HttpClient refuses to send a request message twice, so forward a copy.
            var forwarded = new HttpRequestMessage(request.Method, request.RequestUri)
            {
                Version = request.Version,
                Content = request.Content
            };
            foreach (var header in request.Headers)
            {
                forwarded.Headers.TryAddWithoutValidation(header.Key, header.Value);
            }

            return _client.SendAsync(forwarded, HttpCompletionOption.ResponseHeadersRead, cancellationToken);
        }
    }
}
