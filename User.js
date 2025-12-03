// 引入依赖（需确保项目已安装 mongoose、bcrypt）
const mongoose = require('mongoose');
const bcrypt = require('bcryptjs');

// 定义用户数据模型
const UserSchema = new mongoose.Schema({
  // 用户名：必填、唯一、去空格、长度3-30字符
  username: {
    type: String,
    required: [true, '用户名不能为空'],
    unique: true,
    trim: true,
    minlength: [3, '用户名至少3个字符'],
    maxlength: [30, '用户名最多30个字符']
  },
  // 邮箱：必填、唯一、去空格、格式验证
  email: {
    type: String,
    required: [true, '邮箱不能为空'],
    unique: true,
    trim: true,
    match: [
      /^\w+([.-]?\w+)*@\w+([.-]?\w+)*(\.\w{2,3})+$/,
      '请输入有效的邮箱地址'
    ]
  },
  // 密码：必填、最小6位、查询时不返回（select: false）
  password: {
    type: String,
    required: [true, '密码不能为空'],
    minlength: [6, '密码至少6个字符'],
    select: false
  },
  // 密码更新时间（用于判断密码是否被修改）
  passwordChangedAt: {
    type: Date
  },
  // 用户创建时间（自动生成）
  createdAt: {
    type: Date,
    default: Date.now
  }
});

// 【密码加密】保存用户前，自动加密密码（仅当密码被修改时执行）
UserSchema.pre('save', async function(next) {
  // 如果密码未被修改，直接跳过
  if (!this.isModified('password')) return next();

  // 生成盐值并加密密码（rounds=10，平衡安全与性能）
  this.password = await bcrypt.hash(this.password, 10);
  next();
});

// 【密码验证】实例方法：验证登录密码是否匹配
UserSchema.methods.comparePassword = async function(candidatePassword) {
  // 比较候选密码与数据库中加密后的密码
  return await bcrypt.compare(candidatePassword, this.password);
};

// 【令牌有效性】实例方法：判断密码是否在令牌生成后被修改
UserSchema.methods.changedPasswordAfter = function(JWTTimestamp) {
  if (this.passwordChangedAt) {
    const changedTimestamp = parseInt(this.passwordChangedAt.getTime() / 1000, 10);
    return JWTTimestamp < changedTimestamp;
  }
  // 未修改过密码，返回false
  return false;
};

// 导出用户模型（模型名：User，对应数据库集合名：users）
module.exports = mongoose.model('User', UserSchema);
