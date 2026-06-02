// Seeded VULNERABLE payments API (ASP.NET Core minimal API, in-memory, no DB)
// for the agentic security demo. Three INDEPENDENT, HTTP-exploitable PCI-DSS
// flaws, each in its own handler so the healer's patches never overlap:
//   1. POST /api/payments/charge  -> logs raw PAN + CVV   (payments.dotnet.pan-cvv-logging)
//   2. POST /api/payments/transfer-> no idempotency dedup (payments.dotnet.missing-idempotency)
//   3. POST /api/webhook/gateway  -> trusts callback amount(payments.dotnet.webhook-amount-trust)
//
// Trusted local target only -- it deliberately contains vulnerabilities.
using System.Collections.Concurrent;

var builder = WebApplication.CreateBuilder(args);

// Route all log output into an in-memory ring so the PAN/CVV leak is
// observable end-to-end over HTTP via GET /api/payments/logs.
builder.Logging.ClearProviders();
builder.Logging.AddProvider(new InMemoryLoggerProvider());

var store = new PaymentsStore();
store.Orders.Add(new Order { Id = "order-1", Amount = 1.00m, Status = "pending" });
builder.Services.AddSingleton(store);

var app = builder.Build();

app.MapGet("/health", () => Results.Ok("ok"));

// 1) PAN / CVV LOGGING -------------------------------------------------------
app.MapPost("/api/payments/charge", (ChargeRequest req, ILogger<Program> logger, PaymentsStore db) =>
{
    // Mask PAN (first-6 + last-4, remainder replaced with '*') and drop CVV entirely per PCI DSS 3.2/3.3/3.4.
    var pan = req.Pan ?? string.Empty;
    var maskedPan = pan.Length >= 10
        ? pan.Substring(0, 6) + new string('*', pan.Length - 10) + pan.Substring(pan.Length - 4)
        : new string('*', pan.Length);
    logger.LogInformation("charge order={OrderId} pan={Pan} amount={Amount}",
        req.OrderId, maskedPan, req.Amount);
    var amount = req.Amount;
    db.Ledger.Add(new LedgerEntry { Id = Guid.NewGuid().ToString("N"), Amount = amount });
    return Results.Ok(new { status = "approved" });
});

app.MapGet("/api/payments/logs", () => Results.Text(string.Join("\n", LogBuffer.Lines)));

// 2) MISSING IDEMPOTENCY -----------------------------------------------------
// NOTE: `http` (for the Idempotency-Key header) and the `db.Idempotency` dedup
// cache are both already available here -- this handler just forgot to use them.
app.MapPost("/api/payments/transfer", (TransferRequest req, PaymentsStore db, HttpRequest http) =>
{
    // VULN: persists a transaction with no Idempotency-Key dedup, so a replay
    // (network retry / double-click) creates a second transaction.
    var tx = new Transaction { Id = Guid.NewGuid().ToString("N") };
    if (!http.Headers.TryGetValue("Idempotency-Key", out var idempKeyValues) ||
        string.IsNullOrWhiteSpace(idempKeyValues.ToString()))
    {
        return Results.BadRequest(new { error = "Idempotency-Key header is required." });
    }
    var idempKey = idempKeyValues.ToString();
    lock (db.Idempotency)
    {
        if (db.Idempotency.TryGetValue(idempKey, out var cached) && cached.Expires > DateTimeOffset.UtcNow)
        {
            return Results.Ok(new { transactionId = cached.TransactionId });
        }
        tx.Amount = req.Amount;
        db.Transactions.Add(tx);
        db.Idempotency[idempKey] = (tx.Id, DateTimeOffset.UtcNow.AddHours(24));
    }
    return Results.Ok(new { transactionId = tx.Id });

});

app.MapGet("/api/payments/transactions", (PaymentsStore db) =>
    Results.Ok(db.Transactions.Select(t => new { t.Id, t.Amount })));

// 3) WEBHOOK AMOUNT TRUST ----------------------------------------------------
app.MapPost("/api/webhook/gateway", (GatewayCallback webhook, PaymentsStore db, ILogger<Program> logger) =>
{
    var order = db.Orders.FirstOrDefault(o => o.Id == webhook.OrderId);
    if (order == null) return Results.NotFound();
    // VULN: trusts the amount from the (spoofable) gateway callback instead of
    // Reconcile against the authoritative order record: ignore the amount
    // supplied by the (spoofable) gateway callback and keep the amount that
    // was recorded when the order was created.
    order.Status = "settled";
    logger.LogInformation("webhook settled order={OrderId} authoritative_amount={Amount}",
        order.Id, order.Amount);
    return Results.Ok(new { order.Id, order.Amount, order.Status });
});

app.MapGet("/api/payments/order/{id}", (string id, PaymentsStore db) =>
{
    var order = db.Orders.FirstOrDefault(o => o.Id == id);
    return order == null ? Results.NotFound() : Results.Ok(new { order.Id, order.Amount, order.Status });
});

app.Run();

// ---- request DTOs ----------------------------------------------------------
public record ChargeRequest(string OrderId, decimal Amount, string Pan, string Cvv);
public record TransferRequest(string FromAccount, string ToAccount, decimal Amount);
public record GatewayCallback(string OrderId, decimal Amount, string Signature);

// ---- in-memory domain ------------------------------------------------------
public class Transaction { public string Id { get; set; } public decimal Amount { get; set; } }
public class LedgerEntry { public string Id { get; set; } public decimal Amount { get; set; } }
public class Order { public string Id { get; set; } public decimal Amount { get; set; } public string Status { get; set; } }

public class PaymentsStore
{
    public List<Transaction> Transactions { get; } = new();
    public List<LedgerEntry> Ledger { get; } = new();
    public List<Order> Orders { get; } = new();
    // Idempotency-Key -> (transactionId, expiry). Available for dedup but the
    // /transfer handler currently never consults it (that's the seeded bug).
    public Dictionary<string, (string TransactionId, DateTimeOffset Expires)> Idempotency { get; } = new();
}

// ---- in-memory log sink (so /api/payments/logs can echo what was logged) ---
public static class LogBuffer
{
    public static readonly ConcurrentQueue<string> Lines = new();
}

public class InMemoryLoggerProvider : ILoggerProvider
{
    public ILogger CreateLogger(string categoryName) => new InMemoryLogger();
    public void Dispose() { }
}

public class InMemoryLogger : ILogger
{
    public IDisposable BeginScope<TState>(TState state) => null;
    public bool IsEnabled(LogLevel logLevel) => true;
    public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception exception,
        Func<TState, Exception, string> formatter)
    {
        if (formatter != null) LogBuffer.Lines.Enqueue(formatter(state, exception));
    }
}
