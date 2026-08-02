defmodule AWSAuthReqRetryTest do
  @moduledoc """
  A Req request step re-runs on every retry, against the struct the previous
  attempt left behind — so signing must be idempotent with respect to its own
  output. It was not: `sign_authorization_header/5` honours an `x-amz-date`
  that is already present (`Map.put_new/3`, and the AWS test vectors depend on
  that), so a retried request went back on the wire carrying the first
  attempt's timestamp. Past five minutes AWS answers `Signature expired`.
  """
  use ExUnit.Case, async: true

  @url "https://bedrock-runtime.us-east-1.amazonaws.com/model/m/invoke"
  @stale "20130524T000000Z"

  defp creds do
    AWSAuth.Credentials.from_map(%{
      access_key_id: "AKIAIOSFODNN7EXAMPLE",
      secret_access_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
      region: "us-east-1"
    })
  end

  defp sigv4_step(request) do
    {:aws_sigv4, step} = List.keyfind(request.request_steps, :aws_sigv4, 0)
    step
  end

  defp signed_request do
    Req.new(url: @url, method: :post, body: "{}")
    |> AWSAuth.Req.attach(credentials: creds(), service: "bedrock")
  end

  test "re-signing replaces the previous attempt's date instead of keeping it" do
    request = signed_request()
    step = sigv4_step(request)

    first = step.(request)

    # What Req's retry hands back: the struct the first attempt left behind.
    # Backdated so a preserved header is unmistakable.
    aged = %{first | headers: Map.put(first.headers, "x-amz-date", [@stale])}

    retried = step.(aged)

    assert retried.headers["x-amz-date"] != [@stale],
           "a retried request must not be signed under the first attempt's timestamp"
  end

  test "the retried request is stamped at the moment it is re-signed" do
    request = signed_request()
    step = sigv4_step(request)

    aged = %{step.(request) | headers: Map.put(step.(request).headers, "x-amz-date", [@stale])}

    # The format is fixed-width and zero-padded, so it orders lexicographically
    # — bracketing avoids comparing against a sibling signing that may have
    # landed in an earlier clock second.
    before = AWSAuth.Utils.format_time(NaiveDateTime.utc_now())
    retried = step.(aged)
    later = AWSAuth.Utils.format_time(NaiveDateTime.utc_now())

    [stamped] = retried.headers["x-amz-date"]

    assert stamped >= before and stamped <= later,
           "expected a timestamp from this signing, got #{stamped}"
  end

  test "an explicitly supplied x-amz-date is still honoured on a first signing" do
    # The core signer's documented behaviour, which the AWS test vectors rely on:
    # only the Req plugin drops signature headers, and only its own.
    headers =
      AWSAuth.sign_authorization_header(creds(), "PUT", @url, "bedrock",
        headers: %{"x-amz-date" => @stale},
        payload: "",
        region: "us-east-1",
        return_format: :map
      )

    assert headers["x-amz-date"] == @stale
  end
end
