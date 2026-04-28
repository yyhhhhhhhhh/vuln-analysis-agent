\# 🛡️ 安全漏洞分析 Agent



基于 \*\*LangChain + RAG + Tool Calling\*\* 构建的智能安全漏洞分析 Agent，输入漏洞描述，AI 自动检索知识库、评估危险等级、生成专业的结构化分析报告。



\## ✨ 核心特性



\- 🧠 \*\*自主决策的 Agent 架构\*\* — 基于 Tool Calling 实现 LLM 自主规划工作流

\- 📚 \*\*RAG 检索增强生成\*\* — 基于 ChromaDB 的漏洞知识库语义检索

\- 🔧 \*\*多工具协同\*\* — 集成知识库搜索 + 危险等级评估工具

\- 🎨 \*\*Web 可视化界面\*\* — 基于 Gradio 的实时交互界面，可观察 Agent 执行流程



\## 🛠️ 技术栈



| 组件 | 技术 |

|---|---|

| LLM | DeepSeek Chat |

| Agent 框架 | LangChain |

| 向量数据库 | ChromaDB |

| Embedding | ONNXMiniLM-L6-V2 |

| Web 界面 | Gradio |



\## 🚀 快速开始



\### 1. 安装依赖



\\`\\`\\`bash

pip install langchain langchain-openai langchain-community chromadb gradio

\\`\\`\\`



\### 2. 设置 API Key



\\`\\`\\`bash

\# Windows (cmd)

set DEEPSEEK\_API\_KEY=your-api-key-here



\# Linux/Mac

export DEEPSEEK\_API\_KEY=your-api-key-here

\\`\\`\\`



\### 3. 运行 Web 版



\\`\\`\\`bash

python vuln\_agent\_web.py

\\`\\`\\`



打开浏览器访问 `http://127.0.0.1:7860`



\### 4. 运行命令行版



\\`\\`\\`bash

python vuln\_agent.py

\\`\\`\\`



\## 📂 项目结构



\\`\\`\\`

vuln-analysis-agent/

├── vuln\_agent.py          # 命令行版 Agent

├── vuln\_agent\_web.py      # Gradio Web 版

├── vuln\_kb.txt            # 漏洞知识库

├── README.md

└── .gitignore

\\`\\`\\`



\## 🧠 Agent 工作流程



\\`\\`\\`

用户输入漏洞描述

&#x20;      ↓

LLM 决策：调用 search\_vuln\_kb

&#x20;      ↓

向量数据库检索相关漏洞资料

&#x20;      ↓

LLM 决策：调用 assess\_severity

&#x20;      ↓

基于关键词评估危险等级

&#x20;      ↓

LLM 综合信息，生成结构化报告

\\`\\`\\`



\## 📸 演示截图



（可以把你的 Web 界面截图放进来）



\## 📝 License



MIT

