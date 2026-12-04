package pe.gob.mtc.walletprovider.sync;

import com.fasterxml.jackson.core.JsonParser;
import com.fasterxml.jackson.databind.*;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.*;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Map;
import java.util.concurrent.Flow;
import java.util.concurrent.CompletableFuture;
import java.nio.ByteBuffer;
import java.io.ByteArrayOutputStream;
import java.util.List;

/** Dedicated client_credentials, bounded response, no redirects, no positive cache. */
public final class CertifyHolderStatusTransport {
    static final String SCOPE="mtc-inji-certify/credential.holder-status.read";
    private final URI tokenUri, endpoint;
    private final String client, secret;
    private final HttpClient http;
    private final ObjectMapper json=new ObjectMapper().enable(JsonParser.Feature.STRICT_DUPLICATE_DETECTION).enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS);
    public CertifyHolderStatusTransport(String tokenUrl,String endpointUrl,String client,String secret) {
        tokenUri=uri(tokenUrl); endpoint=uri(endpointUrl);
        if(!endpoint.getPath().equals("/v1/certify/mtc/internal/credential-status/holder-check") || client==null || !client.matches("[A-Za-z0-9_-]{1,128}") || secret==null || secret.isBlank() || secret.length()>1024) throw new IllegalStateException("Invalid Certify status configuration");
        this.client=client;this.secret=secret;
        http=HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(2)).followRedirects(HttpClient.Redirect.NEVER).proxy(new java.net.ProxySelector(){public java.util.List<java.net.Proxy> select(URI u){return java.util.List.of(java.net.Proxy.NO_PROXY);}public void connectFailed(URI u,java.net.SocketAddress a,java.io.IOException e){}}).build();
    }
    private static URI uri(String raw) {
        URI u=URI.create(raw);
        if(!"https".equals(u.getScheme()) || u.getHost()==null || u.getUserInfo()!=null || u.getQuery()!=null || u.getFragment()!=null) throw new IllegalStateException("HTTPS Certify status required");
        return u;
    }
    private static String enc(String s){return URLEncoder.encode(s,StandardCharsets.UTF_8);}
    private HttpResponse<byte[]> post(URI uri,String type,String body,String bearer) throws Exception {
        var request=HttpRequest.newBuilder(uri).timeout(Duration.ofSeconds(4)).header("Content-Type",type).header("Accept","application/json").POST(HttpRequest.BodyPublishers.ofString(body));
        if(bearer!=null)request.header("Authorization","Bearer "+bearer);
        // The future deadline also bounds stalled body reads.
        var future=http.sendAsync(request.build(),info->new LimitedBody());
        try{return future.get(4,java.util.concurrent.TimeUnit.SECONDS);}finally{if(!future.isDone())future.cancel(true);}
    }
    public JsonNode invoke(Map<String,?> request) {
        try {
            var t=post(tokenUri,"application/x-www-form-urlencoded","grant_type=client_credentials&client_id="+enc(client)+"&client_secret="+enc(secret)+"&scope="+enc(SCOPE),null);
            if(t.statusCode()!=200)throw new IllegalStateException("Status unavailable");
            var obj=json.readTree(t.body()); var access=obj.path("access_token");
            if(!access.isTextual() || !access.asText().matches("[A-Za-z0-9_.-]{1,8192}") || !"Bearer".equalsIgnoreCase(obj.path("token_type").asText()) || (obj.has("scope") && !SCOPE.equals(obj.path("scope").asText())) || !obj.path("expires_in").isIntegralNumber() || obj.path("expires_in").asLong()<5)throw new IllegalStateException("Status unavailable");
            var r=post(endpoint,"application/json",json.writeValueAsString(request),access.asText());
            if(r.statusCode()!=200 || r.headers().allValues("Cache-Control").stream().noneMatch(x->java.util.Arrays.stream(x.split(",")).anyMatch(v->v.trim().equalsIgnoreCase("no-store"))))throw new IllegalStateException("Status unavailable");
            return json.readTree(r.body());
        } catch(InterruptedException ex){Thread.currentThread().interrupt();throw new IllegalStateException("Status unavailable");}catch(Exception ex){throw new IllegalStateException("Status unavailable");}
    }
    static final class LimitedBody implements HttpResponse.BodySubscriber<byte[]> {
        private final CompletableFuture<byte[]> body=new CompletableFuture<>();
        private final ByteArrayOutputStream out=new ByteArrayOutputStream(); private Flow.Subscription sub;
        public java.util.concurrent.CompletionStage<byte[]> getBody(){return body;}
        public void onSubscribe(Flow.Subscription s){sub=s;s.request(1);}
        public void onNext(List<ByteBuffer> buffers){for(var b:buffers){if(b.remaining()>16384-out.size()){sub.cancel();body.completeExceptionally(new IllegalArgumentException("Oversize"));return;}byte[] a=new byte[b.remaining()];b.get(a);out.writeBytes(a);}sub.request(1);}
        public void onError(Throwable t){body.completeExceptionally(t);} public void onComplete(){body.complete(out.toByteArray());}
    }
}
