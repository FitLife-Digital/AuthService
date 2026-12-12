using System.Net;
using System.Net.Http.Headers;

namespace AuthService.Services;

public class MemberServiceClient
{
    private readonly HttpClient _httpClient;

    // Dependency injection for HTTP communication
    public MemberServiceClient(HttpClient httpClient)
    {
        _httpClient = httpClient;
    }

    // Check whether a member exists in MemberService
    public async Task<bool> MemberExistsAsync(
        string memberId, string token)
    {
        using var request = new HttpRequestMessage(
            HttpMethod.Get,
            $"api/members/{memberId}");

        // Forward the Admin JWT to MemberService
        request.Headers.Authorization =
            new AuthenticationHeaderValue("Bearer", token);

        // Send the request to MemberService
        using var response = await _httpClient.SendAsync(request);

        // Return false if the member does not exist
        if (response.StatusCode == HttpStatusCode.NotFound)
        {
            return false;
        }

        // Throw an exception if MemberService returns an error
        response.EnsureSuccessStatusCode();

        return true;
    }
}