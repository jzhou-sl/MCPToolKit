// GET /events/negotiate: how an open page hears that a collection changed, so its db listeners refresh at once instead
// of polling. It hands the page a receive-only Web PubSub client URL; the page keeps a WebSocket open to Web PubSub,
// which ArtifactDbTools tells about every write (ArtifactPubSub.cs), so the Function app can sleep while pages are
// open. Each message names a collection, never data, and the page re-reads through db_query, so Cosmos DB still
// decides what it sees. Without Web PubSub there are no pushes: pages re-read when the tab is shown again.
namespace AzureCosmosDB.MCP.Toolkit.Artifact;

public static class ArtifactNegotiateEndpoint
{
    /// <summary>Who may hear about changes: callers with a level, so the owner and the people in policy.json's
    /// cosmos.access.</summary>
    public static bool MayListen(ArtifactViewer viewer) => viewer.Level is not null;

    /// <summary>{"url": "wss://…"}, a Web PubSub client URL for this caller that joins the instance's group and may
    /// only receive. 403 for callers without a level; 404 when Web PubSub isn't configured; 503 when it couldn't be
    /// reached (the page retries).</summary>
    public static async Task<IResult> Handle(HttpContext context)
    {
        var viewer = ArtifactViewer.From(context.User);
        if (!MayListen(viewer) || viewer.Id is null) return Results.StatusCode(StatusCodes.Status403Forbidden);
        if (ArtifactPubSub.Shared is not { } pubsub) return Results.NotFound();

        context.Response.Headers.CacheControl = "no-store"; // the URL carries a token
        try
        {
            var url = await pubsub.ClientUrlAsync(viewer.Id, context.RequestAborted);
            return Results.Json(new { url = url.AbsoluteUri });
        }
        catch (Exception e) when (!context.RequestAborted.IsCancellationRequested)
        {
            context.RequestServices.GetService<ILoggerFactory>()?.CreateLogger(typeof(ArtifactNegotiateEndpoint))
                .LogError(e, "Getting a Web PubSub client URL failed");
            return Results.StatusCode(StatusCodes.Status503ServiceUnavailable);
        }
    }
}
