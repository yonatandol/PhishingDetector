/**
 * Gmail Add-on for Email Phishing Detector (Assignment 1 Bonus)
 *
 * Verdict-First UX:
 * Shows a clear SAFE / SUSPICIOUS / PHISHING verdict + plain-English summary
 * (powered by Gemini AI when enabled on the backend), with Risk Score and AWS
 * observability details tucked neatly into a collapsible Technical Details section.
 */

// Replace this with your live AWS Application Load Balancer URL after Terraform deployment.
const BACKEND_BASE_URL = "REPLACE_WITH_YOUR_ALB_URL";

/**
 * Triggered automatically when a user opens a message in Gmail.
 * @param {Object} e Gmail contextual trigger event
 * @return {Card}
 */
function onGmailMessageOpen(e) {
  const accessToken = e.gmail.accessToken;
  GmailApp.setCurrentMessageAccessToken(accessToken);

  const message = GmailApp.getMessageById(e.gmail.messageId);
  const sender = message.getFrom() || "";
  const replyTo = message.getReplyTo() || "";
  const subject = message.getSubject() || "(no subject)";
  const plainBody = message.getPlainBody() || "";
  const htmlBody = message.getBody() || "";

  const attachments = message.getAttachments().map(function (att) {
    return {
      filename: att.getName(),
      content_type: att.getContentType(),
      size_bytes: att.getSize()
    };
  });

  const rawContent = message.getRawContent() || "";
  const authMatch = rawContent.match(/^Authentication-Results:\s*(.+)$/im);
  const headers = {};
  if (authMatch) {
    headers["Authentication-Results"] = authMatch[1].trim();
  }

  const payload = {
    sender: sender,
    reply_to: replyTo,
    subject: subject,
    body: plainBody.slice(0, 50000),
    html_body: htmlBody.slice(0, 50000),
    headers: headers,
    attachments: attachments,
    source: "gmail_addon"
  };

  try {
    const response = UrlFetchApp.fetch(BACKEND_BASE_URL + "/api/scan", {
      method: "post",
      contentType: "application/json",
      payload: JSON.stringify(payload),
      muteHttpExceptions: true
    });

    const status = response.getResponseCode();
    const data = JSON.parse(response.getContentText());

    if (status < 200 || status >= 300) {
      return buildErrorCard("Backend returned HTTP " + status + ": " + (data.detail || "Unknown error"));
    }
    return buildResultCard(subject, data);
  } catch (err) {
    return buildErrorCard("Could not reach Phishing Detector backend: " + err.message);
  }
}

/**
 * Render a clean, Verdict-First sidebar card in Gmail.
 */
function buildResultCard(subject, data) {
  const score = data.risk_score || 0;
  const level = data.risk_level || "LOW";
  const simple = data.simple_verdict || (data.is_phishing ? "PHISHING" : level === "MEDIUM" ? "SUSPICIOUS" : "SAFE");
  const ai = data.ai_analysis || {};
  const indicators = data.indicators || [];

  var verdictHeadline = "✅ SAFE";
  var verdictColor = "#10b981";
  if (simple === "PHISHING") {
    verdictHeadline = "🚨 PHISHING";
    verdictColor = "#ef4444";
  } else if (simple === "SUSPICIOUS") {
    verdictHeadline = "⚠️ SUSPICIOUS";
    verdictColor = "#f59e0b";
  }

  var summaryText = data.summary || data.verdict || "";
  var sourceLabel = ai.used ? "Hybrid: Rules + Gemini AI" : "Rule-Based Analysis";

  const verdictSection = CardService.newCardSection()
    .addWidget(
      CardService.newDecoratedText()
        .setTopLabel(sourceLabel)
        .setText("<font color=\"" + verdictColor + "\"><b>" + verdictHeadline + "</b></font>")
    )
    .addWidget(
      CardService.newTextParagraph().setText(summaryText)
    );

  // Concise plain-English reasons (prefer AI reasons if available, otherwise top rule titles)
  var reasons = (ai.used && ai.reasons && ai.reasons.length > 0)
    ? ai.reasons.slice(0, 4)
    : indicators.slice(0, 4).map(function (ind) { return ind.title; });

  if (reasons.length > 0) {
    var bullets = reasons.map(function (r) { return "• " + r; }).join("<br>");
    verdictSection.addWidget(
      CardService.newTextParagraph().setText("<b>Key reasons:</b><br>" + bullets)
    );
  }

  // Collapsible Technical Details (Score, AWS Node, Cache, Indicators)
  const techSection = CardService.newCardSection()
    .setHeader("Technical Details")
    .setCollapsible(true)
    .setNumUncollapsibleWidgets(0)
    .addWidget(
      CardService.newDecoratedText()
        .setTopLabel("Risk Score")
        .setText("<b>" + score + " / 100 (" + level + ")</b>")
    )
    .addWidget(
      CardService.newDecoratedText()
        .setTopLabel("AWS Observability")
        .setText(
          "Node: " + (data.served_by || "unknown") +
          "<br>Cache: " + (data.cache_hit ? "HIT" : "MISS") +
          " · Latency: " + (data.latency_ms || 0) + " ms"
        )
        .setWrapText(true)
    );

  if (indicators.length > 0) {
    indicators.slice(0, 6).forEach(function (ind) {
      techSection.addWidget(
        CardService.newDecoratedText()
          .setTopLabel(String(ind.severity || "").toUpperCase() + " (+" + ind.weight + " pts)")
          .setText("<b>" + ind.title + "</b><br>" + ind.detail)
          .setWrapText(true)
      );
    });
  }

  return CardService.newCardBuilder()
    .setHeader(
      CardService.newCardHeader()
        .setTitle("Email Phishing Detector")
        .setSubtitle(subject.slice(0, 55))
    )
    .addSection(verdictSection)
    .addSection(techSection)
    .build();
}

function buildErrorCard(message) {
  return CardService.newCardBuilder()
    .setHeader(CardService.newCardHeader().setTitle("Email Phishing Detector"))
    .addSection(
      CardService.newCardSection().addWidget(
        CardService.newTextParagraph().setText("<b>Error:</b> " + message)
      )
    )
    .build();
}
