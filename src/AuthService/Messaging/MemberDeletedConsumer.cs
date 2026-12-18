using Microsoft.Extensions.Options;
using RabbitMQ.Client;
using RabbitMQ.Client.Events;

namespace AuthService.Messaging;

/// <summary>
/// Listens for MemberDeleted from MemberService via RabbitMQ (asynchronous communication, loose coupling).
/// Runs as a background service for as long as AuthService runs.
///
/// - Own durable queue (auth.member-deleted) bound to exchange fitlife.members / member.deleted
/// - Manual ack: a message is removed from the queue only after it has been processed
/// - Prefetch 1: one message at a time
/// - Retries the connection if RabbitMQ is not ready when the service starts.
///   Once connected, RabbitMQ.Client recovers the connection itself after interruptions.
/// </summary>
public class MemberDeletedConsumer : BackgroundService
{
    private static readonly TimeSpan RetryDelay = TimeSpan.FromSeconds(5);

    private readonly RabbitMqSettings _settings;
    private readonly MemberDeletedMessageProcessor _processor;
    private readonly ILogger<MemberDeletedConsumer> _logger;

    private IConnection? _connection;
    private IChannel? _channel;

    public MemberDeletedConsumer(IOptions<RabbitMqSettings> settings, MemberDeletedMessageProcessor processor,
        ILogger<MemberDeletedConsumer> logger)
    {
        _settings = settings.Value;
        _processor = processor;
        _logger = logger;
    }

    /// <summary>True when the queue exists and the listener is receiving messages. Used in integration tests.</summary>
    public bool IsConsuming { get; private set; }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (string.IsNullOrWhiteSpace(_settings.ConnectionString))
        {
            _logger.LogWarning("RabbitMQ:ConnectionString is missing. The MemberDeleted listener will not start.");
            return;
        }

        while (!stoppingToken.IsCancellationRequested && !IsConsuming)
        {
            try
            {
                await StartConsumingAsync(stoppingToken);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                return;
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Could not connect to RabbitMQ. Retrying in {Delay} seconds.",
                    RetryDelay.TotalSeconds);
                await CloseAsync();
                try { await Task.Delay(RetryDelay, stoppingToken); }
                catch (OperationCanceledException) { return; }
            }
        }
    }

    private async Task StartConsumingAsync(CancellationToken ct)
    {
        var factory = new ConnectionFactory { Uri = new Uri(_settings.ConnectionString) };
        _connection = await factory.CreateConnectionAsync(ct);
        _channel = await _connection.CreateChannelAsync(cancellationToken: ct);

        // Same exchange as MemberService declares (topic, durable)
        await _channel.ExchangeDeclareAsync(exchange: _settings.Exchange, type: ExchangeType.Topic,
            durable: true, cancellationToken: ct);

        // AuthService's own durable queue, so messages are kept while the service is down
        await _channel.QueueDeclareAsync(queue: _settings.Queue, durable: true, exclusive: false,
            autoDelete: false, cancellationToken: ct);
        await _channel.QueueBindAsync(queue: _settings.Queue, exchange: _settings.Exchange,
            routingKey: _settings.RoutingKey, cancellationToken: ct);

        await _channel.BasicQosAsync(prefetchSize: 0, prefetchCount: 1, global: false, cancellationToken: ct);

        var consumer = new AsyncEventingBasicConsumer(_channel);
        consumer.ReceivedAsync += OnMessageReceivedAsync;
        await _channel.BasicConsumeAsync(queue: _settings.Queue, autoAck: false, consumer: consumer,
            cancellationToken: ct);

        IsConsuming = true;
        _logger.LogInformation("Listening on {Exchange}/{RoutingKey} via queue {Queue}.",
            _settings.Exchange, _settings.RoutingKey, _settings.Queue);
    }

    private async Task OnMessageReceivedAsync(object sender, BasicDeliverEventArgs args)
    {
        var channel = _channel!;
        var outcome = await _processor.ProcessAsync(args.Body);

        switch (outcome)
        {
            case MessageOutcome.Ack:
                await channel.BasicAckAsync(args.DeliveryTag, multiple: false);
                break;
            case MessageOutcome.Reject:
                // Invalid message: do not requeue it, so it does not block the next ones
                await channel.BasicNackAsync(args.DeliveryTag, multiple: false, requeue: false);
                break;
            case MessageOutcome.Retry:
                // Temporary failure: wait a moment and requeue the message
                await Task.Delay(RetryDelay);
                await channel.BasicNackAsync(args.DeliveryTag, multiple: false, requeue: true);
                break;
        }
    }

    public override async Task StopAsync(CancellationToken cancellationToken)
    {
        await base.StopAsync(cancellationToken);
        await CloseAsync();
    }

    private async Task CloseAsync()
    {
        IsConsuming = false;
        if (_channel is not null)
        {
            await _channel.DisposeAsync();
            _channel = null;
        }
        if (_connection is not null)
        {
            await _connection.DisposeAsync();
            _connection = null;
        }
    }
}
