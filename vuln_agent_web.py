import os
import gradio as gr
from langchain_openai import ChatOpenAI
from langchain_core.tools import tool
from langchain_core.messages import HumanMessage, ToolMessage, SystemMessage
import chromadb
from chromadb.utils.embedding_functions import ONNXMiniLM_L6_V2

# ══════════════════════════════════════════════════════════════
# 1. 建立漏洞知识库
# ══════════════════════════════════════════════════════════════
print("正在初始化漏洞知识库...")
with open("D:/projects/llm-demo/project1/vuln_kb.txt", "r", encoding="utf-8") as f:
    content = f.read()
vuln_chunks = [c.strip() for c in content.split("\n\n") if c.strip()]

ef = ONNXMiniLM_L6_V2()
client = chromadb.Client()
collection = client.create_collection("vulns", embedding_function=ef)
collection.add(documents=vuln_chunks, ids=[str(i) for i in range(len(vuln_chunks))])
print(f"知识库载入 {len(vuln_chunks)} 条漏洞记录 ✅")

# ══════════════════════════════════════════════════════════════
# 2. 定义工具
# ══════════════════════════════════════════════════════════════
@tool
def search_vuln_kb(query: str) -> str:
    """在漏洞知识库中搜索相关漏洞信息"""
    results = collection.query(query_texts=[query], n_results=2)
    return "\n\n---\n\n".join(results["documents"][0])

@tool
def assess_severity(description: str) -> str:
    """根据漏洞描述评估危险等级"""
    desc = description.lower()
    high = ["rce", "远程代码执行", "命令注入", "sql注入", "任意文件", "webshell", "提权"]
    medium = ["xss", "跨站", "ssrf", "csrf", "信息泄露"]
    low = ["点击劫持", "版本泄露", "目录遍历"]
    if any(kw in desc for kw in high):
        return "危险等级：严重（CVSS 8.0-10.0）\n理由：可完全控制系统或窃取核心数据。"
    elif any(kw in desc for kw in medium):
        return "危险等级：高危（CVSS 5.0-8.0）\n理由：可导致用户会话劫持或敏感信息泄露。"
    elif any(kw in desc for kw in low):
        return "危险等级：中危（CVSS 3.0-5.0）\n理由：影响面较小，需配合其他漏洞。"
    else:
        return "危险等级：待评估\n理由：未匹配到典型特征，建议人工确认。"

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
# 4. Agent 主函数（带流程日志）
# ══════════════════════════════════════════════════════════════
def analyze(description: str):
    if not description.strip():
        return "❌ 请输入漏洞描述", ""
    
    log = []  # 记录Agent执行流程
    log.append(f"📋 收到漏洞描述：{description}\n")
    
    messages = [
        SystemMessage(content="你是专业的安全漏洞分析助手。请：\n1. 调用 search_vuln_kb 查询知识库\n2. 调用 assess_severity 评估危险等级\n3. 综合输出结构化报告：漏洞类型、原理、危害、危险等级、修复建议。"),
        HumanMessage(content=description)
    ]
    
    while True:
        response = llm_with_tools.invoke(messages)
        messages.append(response)
        
        if not response.tool_calls:
            log.append("✅ 分析完成，生成最终报告\n")
            return "\n".join(log), response.content
        
        for tool_call in response.tool_calls:
            tool_name = tool_call["name"]
            tool_args = tool_call["args"]
            log.append(f"🔧 调用工具：{tool_name}")
            log.append(f"   参数：{tool_args}")
            
            tool_func = next(t for t in tools if t.name == tool_name)
            result = tool_func.invoke(tool_args)
            preview = str(result)[:100] + "..." if len(str(result)) > 100 else str(result)
            log.append(f"   结果：{preview}\n")
            
            messages.append(ToolMessage(
                content=str(result),
                tool_call_id=tool_call["id"]
            ))

# ══════════════════════════════════════════════════════════════
# 5. Gradio Web 界面
# ══════════════════════════════════════════════════════════════
with gr.Blocks(title="安全漏洞分析 Agent") as demo:
    gr.Markdown("# 🛡️ 安全漏洞分析 Agent")
    gr.Markdown("基于 **LangChain + RAG + Tool Calling** 构建，输入漏洞描述，AI 自动检索知识库、评估危险等级、生成专业分析报告。")
    
    with gr.Row():
        with gr.Column(scale=1):
            input_box = gr.Textbox(
                label="📝 漏洞描述",
                placeholder="例如：登录接口存在SQL注入，可通过 ' or '1'='1 绕过验证",
                lines=5
            )
            submit_btn = gr.Button("🚀 开始分析", variant="primary")
            
            gr.Examples(
                examples=[
                    "登录页面username参数存在SQL注入，可通过 ' or '1'='1 绕过验证",
                    "用户评论区允许直接提交HTML标签，未做过滤",
                    "文件上传接口未限制文件类型，可上传php文件",
                    "URL参数image_url存在SSRF，可访问内网资源"
                ],
                inputs=input_box,
                label="📌 试试这些示例"
            )
            
            log_box = gr.Textbox(
                label="🔄 Agent 执行流程",
                lines=12,
                interactive=False
            )
        
        with gr.Column(scale=2):
            output_box = gr.Markdown(label="📝 分析报告")
    
    submit_btn.click(
        fn=analyze,
        inputs=input_box,
        outputs=[log_box, output_box]
    )

demo.launch(server_name="127.0.0.1", server_port=7860, share=False, theme=gr.themes.Soft())