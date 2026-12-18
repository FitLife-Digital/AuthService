using System.Text.Json;
using System.Text.RegularExpressions;


namespace AuthService.Messaging;

/// <summary>What should happen to the message in RabbitMQ afterwards.</summary>
public enum MessageOutcome
{
    /// <summary>Processed: remove the message from the queue.</summary>
    Ack,

    /// <summary>Invalid message (poison message): remove it, because it will never become valid.</summary>
    Reject,

    /// <summary>Temporary failure, e.g. database down: requeue the message and try again.</summary>
    Retry
}

/// <summary>
/// Reads and validates a MemberDeleted message and calls MemberDeletedHandler.
/// Kept separate from the RabbitMQ listener so the logic can be unit tested without RabbitMQ.
/// </summary>
public partial class MemberDeletedMessageProcessor
{
    private static readonly JsonSerializerOptions JsonOptions = new() { PropertyNameCaseInsensitive = true };

    private readonly IMemberDeletedHandler _handler;
    private readonly ILogger<MemberDeletedMessageProcessor> _logger;

    public MemberDeletedMessageProcessor(IMemberDeletedHandler handler, ILogger<MemberDeletedMessageProcessor> logger)
    {
        _handler = handler;
        _logger = logger;
    }

    public async Task<MessageOutcome> ProcessAsync(ReadOnlyMemory<byte> body, CancellationToken ct = default)
    {
        MemberDeletedEvent? memberDeleted;
        try
        {
            memberDeleted = JsonSerializer.Deserialize<MemberDeletedEvent>(body.Span, JsonOptions);
        }
        catch (JsonException ex)
        {
            _logger.LogWarning(ex, "MemberDeleted message is not valid JSON and is rejected.");
            return MessageOutcome.Reject;
        }

        var error = Validate(memberDeleted);
        if (error is not null)
        {
            _logger.LogWarning("MemberDeleted message rejected: {Error}. EventId: {EventId}", error, memberDeleted?.EventId);
            return MessageOutcome.Reject;
        }

        var memberId = memberDeleted!.Data!.MemberId!;
        try
        {
            var cancelled = await _handler.HandleAsync(memberId, ct);
            _logger.LogInformation(
                "MemberDeleted processed for member {MemberId}: {Cancelled} login(s) deleted. EventId: {EventId}",
                memberId, cancelled, memberDeleted.EventId);
            return MessageOutcome.Ack;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _logger.LogError(ex, "Error processing MemberDeleted for member {MemberId}. Will retry.", memberId);
            return MessageOutcome.Retry;
        }
    }

    /// <summary>Checks the message against the main rules in member-deleted.v1.schema.json.</summary>
    /// <returns>An error message, or null if the message is valid.</returns>
    public static string? Validate(MemberDeletedEvent? memberDeleted)
    {
        if (memberDeleted is null)
            return "the message is empty";
        if (memberDeleted.EventType != "MemberDeleted")
            return $"forkert eventType '{memberDeleted.EventType}'";
        if (memberDeleted.EventVersion is null || !memberDeleted.EventVersion.StartsWith("1."))
            return $"unknown eventVersion '{memberDeleted.EventVersion}' (only 1.x is supported)";
        if (memberDeleted.Data is null)
            return "data is missing";
        if (memberDeleted.Data.MemberId is null || !ObjectIdPattern().IsMatch(memberDeleted.Data.MemberId))
            return "data.memberId is missing or is not a valid id";

        return null;
    }

    [GeneratedRegex("^[a-f0-9]{24}$")]
    private static partial Regex ObjectIdPattern();
}
