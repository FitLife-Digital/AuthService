namespace AuthService.Messaging;

/// <summary>
/// The message MemberService publishes when a member is deleted.
/// Follows fitlife-docs/contracts/events/member-deleted.v1.schema.json and MemberService's MemberDeletedEvent.
/// The fields are nullable so an incomplete message can be validated and rejected instead of crashing.
/// </summary>
public record MemberDeletedEvent(
    Guid EventId,
    string? EventType,
    string? EventVersion,
    DateTimeOffset OccurredAt,
    string? Source,
    string? CorrelationId,
    MemberDeletedData? Data);

public record MemberDeletedData(string? MemberId, string? DeletedBy);

/// <summary>RabbitMQ settings. Same names as in MemberService (the "RabbitMQ" section).</summary>
public class RabbitMqSettings
{
    public const string SectionName = "RabbitMQ";

    /// <summary>E.g. amqp://guest:guest@rabbitmq:5672. Set with the environment variable RabbitMQ__ConnectionString.</summary>
    public string ConnectionString { get; set; } = string.Empty;

    public string Exchange { get; set; } = "fitlife.members";
    public string RoutingKey { get; set; } = "member.deleted";

    /// <summary>AuthService's own queue. Durable, so messages are kept while the service is down.</summary>
    public string Queue { get; set; } = "auth.member-deleted";
}
