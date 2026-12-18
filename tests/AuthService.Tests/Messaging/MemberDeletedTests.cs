using System.Text.Json;
using AuthService.Messaging;
using AuthService.Repositories;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Moq;

namespace AuthService.Tests.Messaging;

// Messaging tests for the member.deleted consumer: a deleted member must not
// be able to log in (acceptance test T10). Messages use MemberService's format.
[TestClass]
public class MemberDeletedTests
{
    private const string MemberId = "6750c0f1a2b3c4d5e6f70822";

    private static byte[] Message(string? eventType = "MemberDeleted", string? eventVersion = "1.0.0",
        string? memberId = MemberId)
    {
        return JsonSerializer.SerializeToUtf8Bytes(new Dictionary<string, object?>
        {
            ["eventId"] = Guid.NewGuid(),
            ["eventType"] = eventType,
            ["eventVersion"] = eventVersion,
            ["occurredAt"] = DateTime.UtcNow,
            ["source"] = "MemberService",
            ["data"] = new Dictionary<string, object?> { ["memberId"] = memberId, ["deletedBy"] = "admin-1" }
        });
    }

    private static MemberDeletedMessageProcessor Processor(IMemberDeletedHandler handler) =>
        new(handler, NullLogger<MemberDeletedMessageProcessor>.Instance);

    [TestMethod]
    public async Task ValidMessage_DeletesLoginAndAcks()
    {
        var handler = new Mock<IMemberDeletedHandler>();
        handler.Setup(h => h.HandleAsync(MemberId, It.IsAny<CancellationToken>())).ReturnsAsync(1);

        var outcome = await Processor(handler.Object).ProcessAsync(Message());

        Assert.AreEqual(MessageOutcome.Ack, outcome);
        handler.Verify(h => h.HandleAsync(MemberId, It.IsAny<CancellationToken>()), Times.Once);
    }

    [TestMethod]
    public async Task SameEventTwice_SecondTimeFindsNothing_StillAcks()
    {
        var handler = new Mock<IMemberDeletedHandler>();
        handler.SetupSequence(h => h.HandleAsync(MemberId, It.IsAny<CancellationToken>()))
            .ReturnsAsync(1).ReturnsAsync(0);
        var sut = Processor(handler.Object);

        Assert.AreEqual(MessageOutcome.Ack, await sut.ProcessAsync(Message()));
        Assert.AreEqual(MessageOutcome.Ack, await sut.ProcessAsync(Message()));
    }

    [TestMethod]
    [DataRow("MemberCreated", "1.0.0", MemberId, DisplayName = "Forkert eventType")]
    [DataRow("MemberDeleted", "2.0.0", MemberId, DisplayName = "Ukendt version")]
    [DataRow("MemberDeleted", "1.0.0", "ikke-et-id", DisplayName = "Ugyldigt memberId")]
    public async Task InvalidMessage_IsRejected_AndNothingIsDeleted(string type, string version, string memberId)
    {
        var handler = new Mock<IMemberDeletedHandler>();

        var outcome = await Processor(handler.Object).ProcessAsync(Message(type, version, memberId));

        Assert.AreEqual(MessageOutcome.Reject, outcome);
        handler.Verify(h => h.HandleAsync(It.IsAny<string>(), It.IsAny<CancellationToken>()), Times.Never);
    }

    [TestMethod]
    public async Task NotJson_IsRejected()
    {
        var outcome = await Processor(Mock.Of<IMemberDeletedHandler>()).ProcessAsync("ikke json"u8.ToArray());

        Assert.AreEqual(MessageOutcome.Reject, outcome);
    }

    [TestMethod]
    public async Task DatabaseDown_IsRetried()
    {
        var handler = new Mock<IMemberDeletedHandler>();
        handler.Setup(h => h.HandleAsync(MemberId, It.IsAny<CancellationToken>()))
            .ThrowsAsync(new TimeoutException("MongoDB svarer ikke"));

        var outcome = await Processor(handler.Object).ProcessAsync(Message());

        Assert.AreEqual(MessageOutcome.Retry, outcome);
    }

    [TestMethod]
    public async Task Handler_DeletesLoginsForTheMember()
    {
        var users = new Mock<IUserRepository>();
        users.Setup(u => u.DeleteByMemberIdAsync(MemberId)).ReturnsAsync(1);
        var provider = new ServiceCollection().AddScoped(_ => users.Object).BuildServiceProvider();
        var sut = new MemberDeletedHandler(provider.GetRequiredService<IServiceScopeFactory>());

        var deleted = await sut.HandleAsync(MemberId);

        Assert.AreEqual(1, deleted);
        users.Verify(u => u.DeleteByMemberIdAsync(MemberId), Times.Once);
    }
}
