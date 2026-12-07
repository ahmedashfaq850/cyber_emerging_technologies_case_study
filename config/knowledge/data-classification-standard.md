# Acme Data Classification Standard (DCS-2026)

Applies to AI-002, AI-013, AI-014, AI-020. Acme internal summary aligned to ISO/IEC 27001 Annex A 5.12 and NIST AI RMF MAP 4.

## Classification levels
- **Public**: approved for public release (marketing, published rates). No AI restrictions.
- **Internal**: day-to-day business information (procedures, internal knowledge articles). May be processed by approved AI services.
- **Confidential**: customer personal data (names, contact details, account numbers, account balances, support conversations), employee records (performance, compensation, promotion history), financial information about individuals. Processing by an external AI service requires masking or tokenisation of direct identifiers, encryption in transit and at rest, a signed DPA and contractual exclusion from model training.
- **Restricted**: credentials and secrets, security logs and incident data, vulnerability details, special category personal data (health, ethnicity, union membership), payment card data. Must not leave Acme-controlled environments unless explicitly approved by the AI Governance board; masking alone is not sufficient.

## Rules for AI processing
1. Classify before you build: the AI owner records the highest classification processed.
2. Minimise: send the model only the fields needed for the task.
3. Mask or tokenise direct identifiers (names, emails, phone numbers, account numbers) before external processing.
4. Retention of prompts and outputs follows the source data's retention schedule; default 30 days for prompts sent to external providers.
5. Data residency: confidential and restricted data must be processed in approved regions (UK/EU) unless an exception is approved.
