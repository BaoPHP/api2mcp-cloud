'use strict';

// 阶段 07 MVP 实现 · 第 1 周：OpenAPI 解析准确性验证（假设 1）
// 直接调用 lib/generator.js 的 buildTools / resolveSchema，对 5 个复杂 spec 逐字段断言。
// 零依赖，stdout 输出测试结果。

const { buildTools, resolveSchema } = require('../lib/generator.js');

let pass = 0;
let fail = 0;
const failures = [];

function check(name, cond, detail) {
  if (cond) {
    pass++;
    console.log(`  PASS  ${name}`);
  } else {
    fail++;
    failures.push(`${name}${detail ? ' — ' + detail : ''}`);
    console.log(`  FAIL  ${name}${detail ? ' — ' + detail : ''}`);
  }
}

// ---------- S1: Petstore 基础 + 冗长 operationId ----------
const s1 = {
  openapi: '3.0.3',
  info: { title: 'Petstore', version: '1.0.0' },
  servers: [{ url: 'https://petstore3.swagger.io/api/v3' }],
  paths: {
    '/pet/findByStatus': {
      get: {
        operationId: 'findPetsByStatus',
        summary: 'Finds pets by status',
        parameters: [
          { name: 'status', in: 'query', required: true, schema: { type: 'string' } }
        ],
        responses: { '200': { description: 'ok' } }
      }
    },
    '/pet/{petId}': {
      get: {
        operationId: 'getPetById',
        parameters: [{ name: 'petId', in: 'path', required: true, schema: { type: 'integer' } }],
        responses: { '200': { description: 'ok' } }
      },
      post: {
        operationId: 'updatePetWithForm',
        requestBody: { content: { 'application/json': { schema: { type: 'object', properties: { name: { type: 'string' } } } } } },
        responses: { '200': { description: 'ok' } }
      }
    }
  }
};

// ---------- S2: FastAPI anyOf/oneOf/nullable ----------
const s2 = {
  openapi: '3.1.0',
  info: { title: 'FastAPI Nullable', version: '1.0.0' },
  paths: {
    '/profiles': {
      get: {
        operationId: 'list_profiles_profiles_get',
        parameters: [
          { name: 'nickname', in: 'query', required: false, schema: { anyOf: [{ type: 'string' }, { type: 'null' }] } },
          { name: 'score', in: 'query', required: false, schema: { oneOf: [{ type: 'integer' }, { type: 'null' }] } },
          { name: 'tag', in: 'query', required: false, schema: { type: ['string', 'null'] } }
        ],
        responses: { '200': { description: 'ok' } }
      }
    }
  }
};

// ---------- S3: Pydantic requestBody.required 语义 ----------
const s3 = {
  openapi: '3.0.3',
  info: { title: 'Pydantic Body', version: '1.0.0' },
  paths: {
    '/users': {
      post: {
        operationId: 'createUser',
        requestBody: {
          required: true,
          content: {
            'application/json': {
              schema: {
                type: 'object',
                required: ['username'],
                properties: {
                  username: { type: 'string' },
                  email: { type: 'string' },
                  bio: { anyOf: [{ type: 'string' }, { type: 'null' }] }
                }
              }
            }
          }
        },
        responses: { '201': { description: 'created' } }
      }
    }
  }
};

// ---------- S4: Stripe 风格嵌套对象 ----------
const s4 = {
  openapi: '3.0.3',
  info: { title: 'Stripe-like', version: '1.0.0' },
  components: {
    schemas: {
      Address: {
        type: 'object',
        properties: {
          line1: { type: 'string' },
          city: { type: 'string' },
          postal_code: { type: 'string' }
        },
        required: ['city']
      }
    }
  },
  paths: {
    '/customers': {
      get: {
        operationId: 'listCustomers',
        parameters: [
          {
            name: 'filter', in: 'query', required: false,
            schema: {
              type: 'object',
              properties: {
                email: { type: 'string' },
                address: { $ref: '#/components/schemas/Address' }
              }
            }
          }
        ],
        responses: { '200': { description: 'ok' } }
      }
    }
  }
};

// ---------- S5: 飞书/Notion 风格认证头 + 分页 + 多 method ----------
const s5 = {
  openapi: '3.0.3',
  info: { title: 'Feishu-like', version: '1.0.0' },
  components: {
    securitySchemes: {
      bearerAuth: { type: 'http', scheme: 'bearer' },
      apiKey: { type: 'apiKey', in: 'header', name: 'X-App-Token' }
    }
  },
  paths: {
    '/bits/get_list': {
      get: {
        operationId: 'getBitableRecords',
        parameters: [
          { name: 'Authorization', in: 'header', required: true, schema: { type: 'string' } },
          { name: 'page_size', in: 'query', required: false, schema: { type: 'integer', default: 20 } },
          { name: 'page_token', in: 'query', required: false, schema: { type: 'string' } }
        ],
        responses: { '200': { description: 'ok' } }
      },
      post: {
        operationId: 'createBitableRecord',
        requestBody: { content: { 'application/json': { schema: { type: 'object', properties: { fields: { type: 'object' } } } } } },
        responses: { '200': { description: 'ok' } }
      },
      delete: {
        operationId: 'deleteBitableRecord',
        responses: { '200': { description: 'ok' } }
      }
    }
  }
};

console.log('=== 假设 1：OpenAPI 解析准确性验证（5 个复杂 spec）===\n');

// S1
console.log('[S1] Petstore 基础 + 冗长 operationId');
{
  const tools = buildTools(s1, {});
  check('S1 只暴露 GET（默认只读，POST 被过滤）', tools.length === 2, `实际 ${tools.length} 个工具`);
  const find = tools.find(t => t._meta.operationId === 'findPetsByStatus');
  check('S1 GET 工具正确生成', !!find);
  check('S1 query 参数 status 必填', find && find.inputSchema.required && find.inputSchema.required.includes('status'));
  const getById = tools.find(t => t._meta.operationId === 'getPetById');
  check('S1 path 参数 petId 必填', getById && getById.inputSchema.required && getById.inputSchema.required.includes('petId'));
  check('S1 path 参数 location=path', getById && getById._meta.locations.petId === 'path');
}

// S2
console.log('\n[S2] FastAPI anyOf/oneOf/nullable');
{
  const tools = buildTools(s2, {});
  check('S2 冗长 operationId 缩短为前两段', tools.length === 1 && tools[0].name === 'list_profiles', tools[0] && tools[0].name);
  const p = tools[0].inputSchema.properties;
  check('S2 anyOf [string,null] → type=string + nullable', p.nickname && p.nickname.type === 'string' && p.nickname.nullable === true, JSON.stringify(p.nickname));
  check('S2 oneOf [integer,null] → type=integer + nullable', p.score && p.score.type === 'integer' && p.score.nullable === true, JSON.stringify(p.score));
  check('S2 type:[string,null] → type=string + nullable', p.tag && p.tag.type === 'string' && p.tag.nullable === true, JSON.stringify(p.tag));
  const emptySchema = Object.values(p).some(v => !v.type);
  check('S2 无空 schema 分支', !emptySchema);
}

// S3
console.log('\n[S3] Pydantic requestBody.required 语义');
{
  const tools = buildTools(s3, { allowWrite: true });
  check('S3 allowWrite 时 POST 工具生成', tools.length === 1);
  const req = tools[0].inputSchema.required || [];
  check('S3 schema.required 中 username 必填', req.includes('username'), JSON.stringify(req));
  check('S3 可选字段 email 未被误标必填', !req.includes('email'), JSON.stringify(req));
  check('S3 nullable 字段 bio 未被误标必填', !req.includes('bio'), JSON.stringify(req));
  check('S3 body.required=true 未把每个字段都标必填', req.length === 1, `required=${JSON.stringify(req)}`);
}

// S4
console.log('\n[S4] Stripe 风格嵌套对象 + $ref');
{
  const tools = buildTools(s4, {});
  check('S4 GET 工具生成', tools.length === 1);
  const filter = tools[0].inputSchema.properties.filter;
  check('S4 顶层嵌套对象属性展开', filter && filter.properties && !!filter.properties.email);
  check('S4 $ref 引用解析出 address', filter && filter.properties && !!filter.properties.address);
  check('S4 $ref 内层 properties 完整', filter && filter.properties.address && filter.properties.address.properties && !!filter.properties.address.properties.postal_code);
  check('S4 $ref 内层 required 保留', filter && filter.properties.address && Array.isArray(filter.properties.address.required) && filter.properties.address.required.includes('city'));
}

// S5
console.log('\n[S5] 飞书/Notion 风格：认证头 + 分页 + 多 method');
{
  const readOnly = buildTools(s5, {});
  check('S5 默认只读只生成 1 个 GET', readOnly.length === 1, `实际 ${readOnly.length}`);
  const get = readOnly[0];
  check('S5 header 参数 location=header', get && get._meta.locations.Authorization === 'header');
  check('S5 header 参数在 properties 中', get && !!get.inputSchema.properties.Authorization);
  check('S5 分页参数 page_size 默认值保留', get && get.inputSchema.properties.page_size && get.inputSchema.properties.page_size.default === 20);
  const all = buildTools(s5, { allowWrite: true });
  check('S5 allowWrite 时生成 3 个工具', all.length === 3, `实际 ${all.length}`);
}

console.log(`\n=== 结果：${pass}/${pass + fail} PASS ===`);
if (fail) {
  console.log('失败项：');
  failures.forEach(f => console.log('  - ' + f));
  process.exit(1);
}
