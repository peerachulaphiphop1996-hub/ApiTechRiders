using ApiTechRiders.Models;
using ApiTechRiders.Repositories;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Newtonsoft.Json;
using System.Security.Claims;
using System.Text;
using System.Text.RegularExpressions;

namespace ApiTechRiders.Controllers
{
    [Route("api/[controller]")]
    [ApiController]
    public class UsuariosController : ControllerBase
    {
        private readonly RepositoryTechRiders _repo;

        // ==========================================
        // 🛡️ ข้อมูลระบบ — ตามที่ระบุ
        // ==========================================
        public static class SystemConfig
        {
            public const string MAIN_SYSTEM_URL = "http://mms.mobilelife.co.th";
            public const string SYSTEM_PUBLIC_IP = "203.170.229.34";
            public const string SYSTEM_LOCAL_IP = "192.168.1.114";
            public const string SYSTEM_ID = "355659320610722";
            public static readonly string[] SYSTEM_IPS = new string[]
            {
                "203.170.229.34", "192.168.1.114",
                "2405:9800:bc20:f45b:24ea:2fff:fe44:c66f",
                "2405:9800:bc20:f45b:64ea:428d:f8dc:4601",
                "fe80::24ea:2fff:fe44:c66f"
            };
        }

        // 📋 บันทึกเหตุการณ์ภัยคุกคาม
        public class ThreatRecord
        {
            public string ThreatId { get; set; } = Guid.NewGuid().ToString("N");
            public string ThreatType { get; set; } = string.Empty;
            public string SourceIP { get; set; } = string.Empty;
            public string SourceLocation { get; set; } = string.Empty;
            public string DetectedPayload { get; set; } = string.Empty;
            public DateTime DetectedAt { get; set; } = DateTime.UtcNow;
            public string Severity { get; set; } = "Medium";
            public bool IsQuarantined { get; set; } = false;
            public bool SentBackToSource { get; set; } = false;
            public string ActionTaken { get; set; } = string.Empty;
            public string RelatedUserId { get; set; } = string.Empty;
            public string DetectionMethod { get; set; } = string.Empty; // AI Service / Local Engine
        }

        private static readonly List<ThreatRecord> _threatLog = new();

        public UsuariosController(RepositoryTechRiders repo)
        {
            _repo = repo;
        }

        // ======================================================
        // 🛡️ ระบบหลัก: ตรวจจับ → แจ้ง → ส่งกลับแหล่งที่มา
        // ======================================================
        /// <summary>
        /// 🛡️ สแกนและจัดการภัยคุกคาม
        /// ขั้นตอน: 1)เรียกบริการ AI → 2)ถ้าไม่ตอบ ใช้ระบบในตัว → 3)บันทึก → 4)แจ้งแหล่ง → 5)ส่งกลับ
        /// </summary>
        [HttpPost("threat/scan-and-handle")]
        [Authorize]
        public async Task<IActionResult> ScanAndHandleThreat([FromBody] ThreatScanRequest request)
        {
            if (string.IsNullOrWhiteSpace(request.PayloadToScan))
                return BadRequest(new { Message = "ไม่มีข้อมูลที่จะสแกน" });

            string clientIp = GetClientIpAddress();
            string sourceInfo = request.SourceLocation ?? $"IP:{clientIp}";

            // 2️⃣ เรียกบริการ AI — พร้อมระบบสำรองในตัว
            var aiResult = await CallAIScanServiceWithFallback(request.PayloadToScan, sourceInfo);

            if (!aiResult.IsThreatDetected)
                return Ok(new
                {
                    Status = "Clean",
                    Message = "✅ ปลอดภัย — ไม่พบรูปแบบภัยคุกคาม",
                    aiResult.ScanSummary,
                    DetectionMethod = aiResult.DetectionMethod
                });

            // 3️⃣ พบภัยคุกคาม → บันทึก
            var threat = new ThreatRecord
            {
                ThreatType = aiResult.ThreatType,
                SourceIP = clientIp,
                SourceLocation = sourceInfo,
                DetectedPayload = request.PayloadToScan.Length > 500
                    ? request.PayloadToScan.Substring(0, 500) + "...[ตัดข้อความยาว]"
                    : request.PayloadToScan,
                Severity = aiResult.SeverityLevel,
                RelatedUserId = User.FindFirst("IdUsuario")?.Value ?? "ไม่ระบุ",
                DetectionMethod = aiResult.DetectionMethod
            };
            _threatLog.Add(threat);

            // 4️⃣ แจ้งแหล่งที่มา
            bool notified = await NotifySourceOfThreat(threat, aiResult.Reason);

            // 5️⃣ ส่งกลับข้อมูลภัยคุกคาม
            bool sentBack = await ReturnThreatToSource(threat, request.SourceCallbackUrl);
            threat.SentBackToSource = sentBack;
            threat.IsQuarantined = true;
            threat.ActionTaken = $"✅ กักกันอัตโนมัติ | แจ้ง: {(notified ? "สำเร็จ" : "ไม่สำเร็จ")} | ส่งกลับ: {(sentBack ? "สำเร็จ" : "ไม่สำเร็จ")}";

            return Ok(new
            {
                ThreatDetected = true,
                threat.ThreatId,
               
