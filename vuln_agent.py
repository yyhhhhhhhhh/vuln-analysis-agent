import os
from langchain_openai import ChatOpenAI
from langchain_core.tools import tool
from langchain_core.messages import HumanMessage, ToolMessage, SystemMessage
import chromadb
from chromadb.utils.embedding_functions import ONNXMiniLM_L6_V2

# ══════════════════════════════════════════════════════════════
# 1. 建立漏洞知识库（RAG）
# ══════════════════════════════════════════════════════════════
print("正在建立漏洞知识库...")

with open("D:/projects/llm-demo/project1/vuln_kb.txt", "r", encoding="utf-8") as f:
    content = f.read()

# 按空行切分，每个漏洞一段
vuln_chunks = [chunk.strip() for chunk in content.split("\n\n") if chunk.strip()]

ef = ONNXMiniLM_L6_V2()
client = chromadb.Client()
collection = client.create_collection("vulns", embedding_function=ef)
collection.add(
    documents=vuln_chunks,
    ids=[str(i) for i in range(len(vuln_chunks))]
)
print(f"知识库载入 {len(vuln_chunks)} 条漏洞记录 ✅\n")

# ══════════════════════════════════════════════════════════════
# 2. 定义工具
# ══════════════════════════════════════════════════════════════

@tool
def search_vuln_kb(query: str) -> str:
    """在漏洞知识库中搜索与查询相关的漏洞信息，返回最相关的内容。用于查找漏洞的原理、危害和修复建议。"""
    results = collection.query(query_texts=[query], n_results=2)
    docs = results["documents"][0]
    return "\n\n---\n\n".join(docs)

@tool
def assess_severity(description: str) -> str:
    """根据漏洞描述评估危险等级。返回 严重/高危/中危/低危 以及评分理由。"""
    desc = description.lower()
    high_risk_keywords = ["rce", "远程代码执行", "命令注入", "sql注入", "任意文件", "webshell", "提权"]
    medium_risk_keywords = ["xss", "跨站", "ssrf", "csrf", "信息泄露"]
    low_risk_keywords = ["点击劫持", "版本泄露", "目录遍历"]

    if any(kw in desc for kw in high_risk_keywords):
        return "危险等级：严重（CVSS 8.0-10.0）\n理由：涉及远程代码执行或数据库操控，攻击者可完全控制系统或窃取核心数据。"
    elif any(kw in desc for kw in medium_risk_keywords):
        return "危险等级：高危（CVSS 5.0-8.0）\n理由：可导致用户会话劫持或敏感信息泄露，但不直接获取服务器权限。"
    elif any(kw in desc for kw in low_risk_keywords):
        return "危险等级：中危（CVSS 3.0-5.0）\n理由：影响面较小，通常需要配合其他漏洞才能造成实质性危害。"
    else:
        return "危险等级：待评估\n理由：描述中未匹配到典型高危特征，建议人工确认。"

tools = [search_vuln_kb, assess_severity]

# ══════════════════════════════════════════════════════════════
# 3. 初始化 LLM
# ══════════════════════════════════════════════════════════════
llm = ChatOpenAI(
    api_key="api_key="your-api-key-here",",   # 替换成你的 DeepSeek Key
    base_url="https://api.deepseek.com",
    model="deepseek-chat"
)
llm_with_tools = llm.bind_tools(tools)

# ══════════════════════════════════════════════════════════════
# 4. Agent 主循环
# ══════════════════════════════════════════════════════════════
def analyze_vulnerability(description: str):
    print(f"\n{'='*60}")
    print(f"📋 漏洞描述：{description}")
    print(f"{'='*60}\n")

    messages = [
        SystemMessage(content="你是一个专业的安全漏洞分析助手。收到漏洞描述后，请：\n1. 先调用 search_vuln_kb 查询知识库\n2. 再调用 assess_severity 评估危险等级\n3. 最后综合信息，输出一份结构化的漏洞分析报告，包含：漏洞类型、原理、危害、危险等级、修复建议。"),
        HumanMessage(content=description)
    ]

    while True:
        response = llm_with_tools.invoke(messages)
        messages.append(response)

        if not response.tool_calls:
            print("📝 分析报告：\n")
            print(response.content)
            print(f"\n{'='*60}\n")
            break

        for tool_call in response.tool_calls:
            tool_name = tool_call["name"]
            tool_args = tool_call["args"]
            print(f"🔧 调用工具：{tool_name}")
            print(f"   参数：{tool_args}")

            tool_func = next(t for t in tools if t.name == tool_name)
            result = tool_func.invoke(tool_args)
            print(f"   结果：{result[:100]}..." if len(str(result)) > 100 else f"   结果：{result}")
            print()

            messages.append(ToolMessage(
                content=str(result),
                tool_call_id=tool_call["id"]
            ))

# ══════════════════════════════════════════════════════════════
# 5. 测试
# ══════════════════════════════════════════════════════════════
analyze_vulnerability("某登录页面在username参数中存在SQL注入漏洞，可通过' or '1'='1注入绕过验证")
analyze_vulnerability("用户评论区允许直接提交HTML标签，未做过滤")