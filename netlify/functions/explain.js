exports.handler = async (event) => {
  if (event.httpMethod !== "POST") return { statusCode: 405, body: "Method not allowed" };
  try {
    const { score, classification, findings } = JSON.parse(event.body || "{}");
    const prompt = `Explain in 3 complete simple sentences, maximum 55 words. Score ${score}/100, ${classification}. Findings: ${(findings||[]).map(f=>f.title).join(", ") || "none"}. If score is low and findings none, say no warning signs were found, message shows protective wording, still verify independently. Never call it dangerous when score is low. Do not change score.`;
    const res = await fetch(`https://generativelanguage.googleapis.com/v1beta/models/gemini-3.5-flash-lite:generateContent?key=${process.env.GEMINI_API_KEY}`, {
      method: "POST", headers: {"Content-Type":"application/json"},
      body: JSON.stringify({contents:[{parts:[{text:prompt}]}]})
    });
    const data = await res.json();
    const explanation = data?.candidates?.[0]?.content?.parts?.[0]?.text;
    if (!explanation) throw new Error("No AI explanation");
    return { statusCode: 200, headers: {"Content-Type":"application/json"}, body: JSON.stringify({explanation}) };
  } catch {
    return { statusCode: 500, body: JSON.stringify({error:"AI unavailable"}) };
  }
};